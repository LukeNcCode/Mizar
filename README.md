<div align="center">

<img src="assets/mizar-icon.png" alt="Mizar Logo" width="112" height="112" />

# Mizar

**开源、无广告的压缩与归档工具：支持传统 `.zip / .7z / .tar.gz`，以及可检索、可分权限加密的自研格式 `.mzf / .mzb / .mzx`。**

[![Release](https://img.shields.io/github/v/release/LukeNcCode/Mizar?color=0067C0&label=Release)](https://github.com/LukeNcCode/Mizar/releases/latest)
[![License: LGPL-3.0](https://img.shields.io/badge/License-LGPL--3.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Built%20with-Rust-orange.svg)](https://www.rust-lang.org/)
[![Format](https://img.shields.io/badge/Format-MZAR%20v1.1-38BDF8.svg)](docs/SPEC.md)
[![Windows](https://img.shields.io/badge/Windows-Desktop%20GUI%20%2B%20Explorer%20Preview-0F7B0F.svg)](#windows-资源管理器集成)

简体中文 | [English](README_EN.md)

**[下载 Windows 安装包 (Setup.exe)](https://github.com/LukeNcCode/Mizar/releases/latest)** · **[绿色便携版 (ZIP)](https://github.com/LukeNcCode/Mizar/releases/latest)** · **[更新日志](CHANGELOG.md)** · **[格式规范](docs/SPEC.md)** · **[安全说明](SECURITY.md)** · **[多语言翻译](docs/LOCALIZATION.md)**

<br/>

<img src="assets/demo/home-dark.png" alt="Mizar 三栏检查器桌面界面" width="880" />

</div>

---

日常互传文件时，Mizar 可以像 7-Zip、Bandizip 一样右键解压和打包 **`.zip` / `.7z` / `.tar.gz`**，开源免费且无广告。归档个人资料、上传网盘/NAS 或向多人分发加密包时，使用 Mizar 的开放格式（**`.mzf` / `.mzb` / `.mzx`**）还可以直接做到下面几件事：

- 不解压到硬盘，直接全文或正则搜索包内文本、代码与 Word / Excel / PPT / PDF；
- 远程网盘、NAS 上的归档按需拉取字节区间，不用先下载整个压缩包；
- 一个包配多把不同权限的密码，按目录隔离，改密和撤销钥匙不重压数据；
- 免驱动把压缩包挂成 Windows 只读盘符（如 `M:\`），外部程序随读随解。

---

## 实机演示

### 1. 网盘 / NAS 归档：不下载整包直接浏览与搜索
> 实测通过 **OpenList 挂载夸克网盘** 里的 `74.91 MiB` 加密 `.mzx` 归档，只消耗了 **`256 KiB` 流量（节省 99.67%，2 次 HTTP Range 请求）** 就打开了完整目录，并支持直接搜索正文（含 Word / Excel / PPT / PDF）和按需提取单个文件。
>
> 支持群晖 / 飞牛 / 威联通 NAS、WebDAV、OpenList / AList、OSS / COS / R2 / S3 预签名链接与 GitHub Release，自动读取 Windows 系统代理，局域网和 `localhost` 自动直连。

<div align="center">
  <img src="assets/demo/demo-http.gif" alt="OpenList 挂载夸克网盘 HTTP Range 直读演示" width="880" />
</div>

### 2. 一包多钥匙（分目录权限加密）与 0.1 秒改密 / 撤销
> 同一个压缩包可以设 **1 把管理员主密码 + 最多 63 把子密码**。不同密码只能看到和解密各自授权的目录，未授权目录连文件名都是密文；多人共享的目录只存一份。
>
> 改密、新增子密码、重置遗忘密码或撤销临时密码，都只重写归档末尾约 4 KiB 的钥匙环（撤销时物理擦除旧字节），大约 **0.1 秒完成**，不用重新压缩数据。适合放在 NAS 或共享目录里的单份归档动态调权，也适合几十 GB 大包再次外发前直接收口或加权。

<div align="center">
  <img src="assets/demo/demo-multikey.gif" alt="多密码分权限加密与切换钥匙演示" width="880" />
</div>

### 3. Windows 免驱动挂载只读虚拟盘（`M:\`）
> 基于 Windows 10/11 自带的云文件过滤组件（`cldapi.dll`），**不需要管理员权限，也不用装 Dokany / WinFsp 等第三方驱动**。本地包、分卷包、加密包或 HTTP 远程包都能直接挂成只读盘符 `M:\`。
>
> Word、播放器、IDE 打开哪个文件，才在内存里按块解密对应内容，不往硬盘解包；切包或退出程序时自动卸载。

<div align="center">
  <img src="assets/demo/demo-mount.gif" alt="Windows 免驱只读虚拟盘挂载演示" width="880" />
</div>

---

## 功能对比

| 功能 | **Mizar** | 7-Zip | Bandizip |
| :--- | :---: | :---: | :---: |
| 开源免费、无广告 | **LGPL-3.0** | 开源 | 免费版含广告 |
| 右键打包 / 解压 `.zip / .7z / .tar.gz` | **支持** | 支持 | 支持 |
| 免解压全文 / 正则搜索（含 Word / Excel / PPT / PDF） | **内置倒排索引** | 不支持 | 不支持 |
| 跨多个压缩包目录并行搜索 | **支持** | 不支持 | 不支持 |
| 网盘 / NAS / HTTP Range 不下整包直读 | **支持（省流 99%+）** | 不支持 | 不支持 |
| 一包多密码分目录加密 + 0.1 秒改密 / 撤销 | **支持** | 不支持 | 不支持 |
| 免驱挂载只读虚拟盘（`M:\`） | **内置（免提权）** | 不支持 | 不支持 |
| 分卷免合并直接浏览 / 搜索 / 挂载 | **`.part001.mzx` 直读** | 需完整顺序读取 | 需完整顺序读取 |
| 增量追加、可撤回删除、历史 Diff、空间回收 | **多版本快照** | 需全量重压 | 需全量重压 |
| 资源管理器 `Alt+P` 预览窗格浏览与搜索 | **免提权集成** | 不支持 | 不支持 |
| 界面与语言 | **三栏检查器（Tauri 2 · 四语言）** | Win32 | Win32 |

---

## 主要特性

### 三挡后缀，统一开放格式（`MZAR v1.1`）
格式通过文件头魔数识别，后缀只用来区分压缩挡位和图标：

| 后缀 | 挡位 | 压缩方式 | 适用场景 |
| :---: | :--- | :--- | :--- |
| **`.mzf`** | **极速 (Fast)** | 多核 LZ4 + 自动跳过音视频/图片等不可压文件 | 大体积素材快速打包、高频读写 |
| **`.mzb`** | **均衡 (Balanced · 默认)** | Zstd + 同类小文件聚类 + FastCDC 跨文件去重 | 日常文档、代码库、资料归档 |
| **`.mzx`** | **极限 (Extreme)** | 16 MiB 固实 LZMA2（内置 7-Zip ASM/C 微核）+ PE/x86 BCJ 预处理 + 去重 | 压缩率对齐 7z，同时保留单文件随机抽取 |

### 检索、预览、低内存流式引擎与分卷
- **单包与多包并行搜索**：内置 UTF-8 Trigram + 中文 CJK Bigram 分桶倒排索引，同时索引 `.docx` / `.xlsx` / `.pptx` / `.pdf` 正文；选定文件夹即可多核并行扫描所有归档。
- **内存预览与本机打开**：文本和图片直接在内存解密查看，不写临时明文；双击 Office / PDF 文件会通过临时沙箱调起本机软件，退出后自动清理。
- **流式低内存压缩与解压**：大文件采用有界内存的磁盘到磁盘流式管线打包和 256 MiB 窗口化并行解压，处理几 GB 单文件也不会吃满内存；`.7z` 打包同样采用流式直写。
- **分卷直读**：内置 `50M`（邮箱）/ `190M`（聊天）/ `1.9G`（GitHub Release）/ `3.9G`（FAT32）及自定义分卷大小，默认命名为 `*.part001.mzx` .. `*.part00N.mzx`。每卷保留专属图标，双击任意一卷即可直接浏览、搜索、提取或挂载（兼容 `.001` 命名）。
- **增量快照与整理**：支持尾部追加（`append`）、可回溯移除（`remove`）、版本切换与 `diff`，以及空间回收（`compact`）。
- **传统格式流式互转**：支持浏览、解压、打包 `.zip` / `.7z` / `.tar` / `.tar.gz`，并可不经过临时目录直接流式转换为 `.mzf / .mzb / .mzx`。
- **桌面端界面与多语言**：三栏检查器布局（左侧目录树、中间文件列表、右侧属性与快捷工具），明暗双主题，内置简体中文、繁体中文、英文、日文，支持外置 JSON 翻译包（见 [docs/LOCALIZATION.md](docs/LOCALIZATION.md)）。

### 加密与安全防护
- **三种加密模式**：`FullStealth`（文件内容、文件名、大小和搜索索引全密文）、`ContentOnly`（文件列表可见，内容与索引加密）、`MultiScope`（多密码分目录密码学隔离）。
- **加密算法**：Argon2id（标准 64 MiB / 高强度 256 MiB）+ XChaCha20-Poly1305 AEAD（每块独立 192-bit 随机 Nonce，绑定文件头与槽位 AAD）+ 带密钥 BLAKE3 MAC + `Zeroize` 内存密钥清零。
- **解包防护**：拦截 Zip-Slip 与 NTFS 符号链接/联接逃逸、流式 Zip-Bomb 熔断、128 MiB LZMA2 解码内存上限、Roaring 索引反序列化长度校验，以及本机打开危险后缀拦截（禁止直接执行脚本、可执行文件与带宏文档）。详见 [SECURITY.md](SECURITY.md)。

### Windows 资源管理器集成
- **免管理员权限注册**：纯 HKCU 写入，提供 `.mzf / .mzb / .mzx` 分色图标、Mizar 与 `.zip / .7z / .tar.gz` 级联右键菜单，支持把文件夹直接拖到桌面图标打包。
- **资源管理器预览窗格（`Alt+P`）**：由离线组件 `mizar_preview.dll` 提供，单击归档即可在右侧窗格浏览目录、解锁密码并搜索文本；通过内容哈希影拷贝机制实现覆盖安装热更新。

---

## 下载与安装

前往 **[GitHub Releases](https://github.com/LukeNcCode/Mizar/releases/latest)** 获取对应版本：
- **`Mizar-v*-windows-x86_64-setup.exe`**（推荐）：普通用户权限即可安装，可选注册资源管理器预览窗格、右键菜单、文件图标和 `mizar` 命令行 `PATH`。
- **`Mizar-v*-windows-x86_64.zip`**：绿色便携版，解压运行 `mizar-gui.exe`，在右上角或右侧栏点击「系统集成」即可按需开关右键菜单和预览窗格。
- **Linux / macOS**：提供单文件命令行版本 `mizar`。

> **关于 Windows SmartScreen 提示**：项目尚未购买商业 EV 代码签名证书，首次运行安装包时 Windows 可能会弹出「Windows 已保护你的电脑」提示，点击「更多信息 → 仍要运行」即可。所有发行包均由 [GitHub Actions](https://github.com/LukeNcCode/Mizar/actions) 从公开源码自动编译并附带 `.sha256` 校验文件，可自行核验或从源码编译。

---

## 命令行示例（CLI）

<details>
<summary>展开常用 CLI 命令（打包 / 分权限加密 / 跨包搜索 / 钥匙管理 / 虚拟盘挂载 / HTTP 直读）</summary>

```bash
# 1. 三挡打包（自动补全后缀，默认均衡档 .mzb 并建立全文索引）
mizar pack ./docs ./src -o backup                  # 均衡档 -> backup.mzb
mizar pack ./media -t fast -o media_fast           # 极速档 -> media_fast.mzf
mizar pack ./game -t extreme -o game_archive       # 极限档 -> game_archive.mzx

# 2. 加密打包（默认全包加密；加 --kdf-high 启用 256 MiB Argon2id）
mizar pack ./secrets -o vault --encrypt --kdf-high

# 3. 多密码分权限加密（主密码看全包，子密码只看各自授权目录）
mizar pack ./company_project -o delivery --encrypt \
  --scope-key "财务部::finance,public" \
  --scope-key "研发部::src,public"

# 4. 0.1 秒改密与钥匙环管理（不重压数据）
mizar passwd vault.mzb
mizar keys list delivery.mzb
mizar keys add delivery.mzb --label "审计组" --scopes "finance,public"
mizar keys reset delivery.mzb --slot 1
mizar keys revoke delivery.mzb --slot 2

# 5. 免解压全文 / 正则搜索（支持单包、URL 或整个目录并行扫包）
mizar search backup.mzb "验收标准"
mizar search ./all_backups --regex -i "ERR_[0-9]{4}"

# 6. 远程 HTTP Range 直读、搜索与按需提取
mizar ls https://nas.example.com/archive/2026_docs.mzb --http-user admin
mizar search https://nas.example.com/archive/2026_docs.mzb "合同编号"
mizar extract https://nas.example.com/archive/2026_docs.mzb --select docs/contract.docx -d ./out

# 6b. 本地 HTTP Range 分享服务（实时显示流量节省比例）
mizar serve ./my_archives --port 8765

# 7. Windows 免驱只读虚拟盘挂载（按回车卸载）
mizar mount backup.mzb --drive M

# 8. 分卷打包、拆分与合并（免合并直接 ls / search / extract / mount）
mizar pack ./big_data -o release --split 190M
mizar split backup.mzb --size 50M
mizar ls backup.part001.mzb
mizar merge backup.part001.mzb

# 9. 增量追加、可撤回移除、历史对比、空间回收与传统格式转换
mizar append backup.mzb ./new_notes.md
mizar remove backup.mzb logs/old.log
mizar history backup.mzb
mizar diff backup.mzb --from 1 --to 3
mizar compact backup.mzb
mizar convert legacy.zip -o upgraded -t balanced

# 10. Windows 资源管理器预览窗格与右键菜单管理
mizar preview register
mizar preview status
mizar preview unregister
```

</details>

---

## 从源码构建

需要 Rust `1.80+`（Windows 支持 MSVC 或 MinGW-w64 `x86_64-pc-windows-gnu`）：

```bash
# 编译工作区 Release（mizar.exe、mizar-gui.exe）与资源管理器预览组件 mizar_preview.dll
cargo build --release --workspace
cargo build --release -p mizar-preview

# 运行全部 50 项单元与集成测试（安全审计、大文件流式矩阵、HTTP Range、虚拟盘挂载、多密码隔离等）
cargo test --workspace
```

```text
Mizar/
├── assets/                 # 应用图标、.mzf/.mzb/.mzx 分档图标与演示截图
├── crates/
│   ├── mizar-format/       # MZAR v1.1 二进制格式、KeyRing 编解码与路径安全校验
│   ├── mizar-crypto/       # Argon2id、XChaCha20-Poly1305 AEAD、分舱密钥封装、BLAKE3 MAC 与 Zeroize
│   ├── mizar-chunk/        # LZ4 / Zstd / LZMA2(7-Zip ASM/C 微核)+BCJ、媒体跳过与行对齐 FastCDC
│   ├── mizar-index/        # UTF-8 Trigram + 中文 CJK Bigram 分桶倒排索引与正则剪枝
│   ├── mizar-core/         # 核心引擎（流式打包解压/Office&PDF检索/HTTP Range/钥匙环/多包搜索/分卷/虚拟盘）
│   ├── mizar-cli/          # 命令行工具 (mizar) 与本地 HTTP Range 服务 (mizar serve)
│   ├── mizar-gui/          # Tauri 2 三栏检查器桌面端 (mizar-gui) 与四语言本地化
│   └── mizar-preview/      # Windows 资源管理器 IPreviewHandler COM 预览窗格
└── docs/
    ├── SPEC.md             # MZAR v1.1 格式与密码学规范
    └── LOCALIZATION.md     # 多语言外置翻译包说明
```

---

## 开源协议

基于 [GNU Lesser General Public License v3.0 (LGPL-3.0-or-later)](LICENSE) 开源（附带 [GPL-3.0 原文](COPYING)）。修改 Mizar 源码须按 LGPL-3.0 开源，第三方软件可按 LGPL 条款集成调用。欢迎提 Issue、PR 与安全反馈。
