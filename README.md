<div align="center">

<img src="assets/mizar-icon.png" alt="Mizar Logo" width="112" height="112" />

# Mizar · 开阳星

**开源、零广告的 Win11 原生风压缩软件 & 新一代加密可检索归档引擎**

[![Release](https://img.shields.io/github/v/release/LukeNcCode/Mizar?color=0067C0&label=Release)](https://github.com/LukeNcCode/Mizar/releases/latest)
[![License: LGPL-3.0](https://img.shields.io/badge/License-LGPL--3.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-Pure%20Rust-orange.svg)](https://www.rust-lang.org/)
[![Format](https://img.shields.io/badge/Format-MZAR%20v1.1-38BDF8.svg)](docs/SPEC.md)
[![Windows](https://img.shields.io/badge/Windows-Win11%20Fluent%202%20%2B%20Explorer%20Preview-0F7B0F.svg)](#windows-资源管理器原生集成)

简体中文 | [English](README_EN.md)

**[下载 Windows 安装包 (Setup.exe)](https://github.com/LukeNcCode/Mizar/releases/latest)** · **[绿色便携版 (ZIP)](https://github.com/LukeNcCode/Mizar/releases/latest)** · **[更新日志](CHANGELOG.md)** · **[格式规范](docs/SPEC.md)** · **[安全架构](SECURITY.md)**

<br/>

<img src="assets/demo/home-dark.png" alt="Mizar Win11 Fluent 2 主界面" width="880" />

</div>

---

**Mizar（开阳星）** 以北斗七星中的目视双星命名——古人常以能否分辨开阳与辅星检验目力，寓意即使海量文档被致密压缩并严密加密，你依然可以**不拆封、不落盘、毫秒级洞悉包内一切**。

日常给外部发送文件，Mizar 可以像 Bandizip / 7-Zip 一样右键解压与打包 **`.zip` / `.7z` / `.tar.gz`**，开源免费无广告；而当你使用 Mizar 专属格式（**`.mzf` / `.mzb` / `.mzx`**）归档自己的资料、上传网盘/NAS 或向多部门分发加密文件时，它会解锁传统压缩格式在架构上做不到的三大能力：

---

## 实机演示

### 1. 云盘 / NAS 压缩包：免全量下载直读与秒搜
> 实测通过 **OpenList 挂载夸克网盘** 中的 `74.91 MiB` 加密 `.mzx` 归档，仅消耗 **`256 KiB` 流量（节省 99.67% 流量 · 2 次 HTTP Range 请求）** 即可秒开目录、免解压全文秒搜（含 Word / Excel / PPT / PDF）并按需单文件提取。
>
> 支持群晖 / 飞牛 / 威联通 NAS、WebDAV、OpenList / AList、OSS / COS / R2 / S3 预签名链接及 GitHub Release，自动读取 Windows 系统代理（局域网与 `localhost` 自动直连）。

<div align="center">
  <img src="assets/demo/demo-http.gif" alt="OpenList + 夸克网盘 HTTP Range 免全量下载直读演示" width="880" />
</div>

### 2. 一包多钥匙（多密码分权限加密）+ 0.1 秒钥匙环热管理
> 一份压缩包可配置 **1 把管理员主密码 + 最多 63 把角色/部门专属密码**。输入不同密码只能解密并看到各自授权的文件夹，**未授权目录在密码学上连文件名都完全不可见**；多部门共享目录仅存一份零冗余。
>
> 后续改密、增发新钥匙、重置遗忘密码或收回临时协作钥匙，均只重写归档尾部约 4 KB 钥匙环（撤销时物理清零擦除旧字节），**约 0.1 秒完成、零数据重压**——适合 **NAS / 共享目录单源归档** 实时调整权限，或几十 GB 大包**二次外发前一键收口 / 增发权限**，彻底省去解开重压整包的时间。

<div align="center">
  <img src="assets/demo/demo-multikey.gif" alt="多密码分权限加密与一键切换钥匙演示" width="880" />
</div>

### 3. Windows 原生免驱只读虚拟盘挂载（`M:\`）
> **无需管理员权限、无需安装 Dokany / WinFsp 等任何第三方驱动**（直接基于 Windows 10/11 系统内置云文件过滤引擎 `cldapi.dll`），一键将本地包、分卷包、多密码加密包乃至网络直读包挂载为只读虚拟盘符 `M:\`。
>
> 外部软件（Word、播放器、IDE、资源管理器）读哪个文件才按块在内存中解密，**硬盘零解压占用**，切包或关闭软件自动安全卸载零残留。

<div align="center">
  <img src="assets/demo/demo-mount.gif" alt="Windows 原生免驱只读虚拟盘挂载演示" width="880" />
</div>

---

## 与传统压缩软件对比

| 能力维度 | **Mizar 开阳星** | 7-Zip | Bandizip |
| :--- | :---: | :---: | :---: |
| 开源免费 · 零弹窗广告 | **LGPL-3.0 开源** | 开源 | 免费版含广告 |
| 传统格式右键打包 / 解压（`.zip / .7z / .tar.gz`） | **原生支持** | 支持 | 支持 |
| 默认免解压全文 & 正则秒搜（含 **Word / Excel / PPT / PDF**） | **毫秒级索引秒搜** | 不支持 | 不支持 |
| 跨多个压缩包目录并行全局秒搜 | **内置支持** | 不支持 | 不支持 |
| **云端 / NAS / 网盘 (OpenList)** 免全量下载直读与秒搜 | **HTTP Range 直读省流 99%+** | 不支持 | 不支持 |
| **一包多钥匙**（不同密码解密不同目录 + 0.1 秒撤销/改密） | **原生支持** | 不支持 | 不支持 |
| **免驱动挂载只读虚拟盘（`M:\`）** | **内置免驱零提权** | 不支持 | 不支持 |
| 智能分卷免合并直读 / 秒搜 / 挂载（每卷保留专属图标） | **`.part001.mzx` 直读** | 需完整顺序读取 | 需完整顺序读取 |
| 尾部增量追加 / 可回溯移除 / 跨版本 Diff / 整理瘦身 | **不可变多版本快照** | 全量重排 | 全量重排 |
| Windows 资源管理器 `Alt+P` 右侧窗格直接浏览与搜索 | **免提权原生集成** | 不支持 | 不支持 |
| 界面风格 | **Win11 Fluent 2（Tauri 2）** | 经典 Win32 | Win32 |

---

## 核心特性一览

### 三挡专属后缀，同一套开放格式（`MZAR v1.1`）
解析器完全通过魔数识别，后缀仅用于直观区分压缩挡位与分色图标：

| 后缀 | 挡位 | 核心引擎 | 适用场景 |
| :---: | :--- | :--- | :--- |
| **`.mzf`** | **极速档 (Fast)** | 全核并发 LZ4 + 智能跳过音视频/图片等不可压媒体 | 大体量素材快速打包、秒级读写 |
| **`.mzb`** | **均衡档 (Balanced · 默认)** | Zstd + 同类小文件聚类 + FastCDC 跨文件去重 | 日常办公、代码库、资料归档（速度与体积兼顾） |
| **`.mzx`** | **极限档 (Extreme)** | 16 MiB 固实 LZMA2 + 自动 PE/x86 BCJ 预处理 + 去重 | 极致压缩率（对齐并超越 7z），仍保留单文件秒抽 |

### 免解压检索、无痕查看与智能分卷
- **单包 & 跨多包并行秒搜**：内置 UTF-8 Trigram + 中文 CJK Bigram 分桶倒排索引，同时解析 **`.docx` / `.xlsx` / `.pptx` / `.pdf`** 正文；点击「跨包秒搜」即可多核并行扫描整个文件夹下的全部归档。
- **纯内存无痕预览**：加密包在内存中按需解密文本与图片（零临时明文落盘）；双击 Word / Excel / PPT / PDF 可直接调用本机软件查看，关闭 Mizar 自动清理临时沙箱。
- **智能分卷 & 免合并直读**：内置邮箱 `50M` / 微信 `190M` / GitHub `1.9G` / FAT32 `3.9G` 及自定义分卷，默认生成 **`*.part001.mzx` .. `*.part00N.mzx`**——每一卷都保留 Mizar 挡位图标，双击任意分卷即可直接浏览、搜正文、提取或挂载虚拟盘（同时向下兼容 `.001` 命名）。
- **尾部增量快照 & 整理瘦身**：支持零重压追加文件（`append`）、可回溯移除（`remove`）、历史快照切换与 `Diff` 对比，以及原子空间回收（`compact`）。
- **传统格式零落盘流式兼容**：原生浏览、安全解压、右键快捷打包 `.zip` / `.7z` / `.tar` / `.tar.gz`，并支持**零临时文件一键流式转换**为 `.mzf / .mzb / .mzx`。

### 五道安全防线与现代密码学
- **三模式认证加密**：`FullStealth`（全包隐身加密，连文件名/大小/索引全密文，香农熵 `7.999999 / 8.0`）、`ContentOnly`（列表可见、内容与索引强加密）、`MultiScope`（一包多钥匙分舱密码学隔离）。
- **密码学原语**：**Argon2id**（标准 64 MiB / 高密级 256 MiB 抗暴力破解）+ **XChaCha20-Poly1305 AEAD**（每块独立 192-bit 随机 Nonce 与头部/槽位 AAD 绑定）+ **带密钥 BLAKE3 MAC**（防 1-bit 篡改与降级攻击）+ 全程 `Zeroize` 内存密钥自动清零。
- **运行时防护**：Zip-Slip / NTFS 符号链接与联接逃逸拦截、流式 Zip-Bomb 熔断、128 MiB LZMA2 解码内存上限、256 MiB 窗口化并行解压。详见 [SECURITY.md](SECURITY.md)。

### Windows 资源管理器原生集成
- **零管理员权限一键开关**：HKCU 级注册，支持 `.mzf / .mzb / .mzx` 分档彩色图标、支持 Mizar 与传统 `.zip / .7z / .tar.gz` 的级联右键菜单、以及拖拽文件夹到桌面图标直接压缩。
- **资源管理器右侧预览窗格（`Alt+P`）**：由纯离线精简版 `mizar_preview.dll` 驱动，在资源管理器单击归档即可零落盘浏览列表、输入主密码或分域钥匙解锁、并原地搜索与预览文本；采用内容哈希影拷贝机制实现零中断热更新。

---

## 下载与安装

1. 前往 **[GitHub Releases](https://github.com/LukeNcCode/Mizar/releases/latest)** 下载：
   - **`Mizar-v*-windows-x86_64-setup.exe`**（推荐）：免管理员权限一键安装，自动注册资源管理器预览窗格、右键菜单、三挡图标与 `mizar` 命令行 `PATH`。
   - **`Mizar-v*-windows-x86_64.zip`**：绿色便携版，解压双击 `mizar-gui.exe`，点击右上角「系统集成」即可启用右键菜单与预览窗格。
   - **Linux / macOS**：同步提供独立编译的单文件命令行版本 `mizar`。

> **关于 Windows SmartScreen 提示**：Mizar 为个人开源项目，目前尚未购买商业 EV 代码签名证书，首次运行安装包时 Windows 可能会弹出「Windows 已保护你的电脑」蓝框提示——点击 **「更多信息 → 仍要运行」** 即可。所有发行产物均由本仓库 [GitHub Actions](https://github.com/LukeNcCode/Mizar/actions) 公开源码自动构建并附带 `.sha256` 校验文件，欢迎核验或从源码自行编译。

---

## 命令行快速上手（CLI）

<details>
<summary>点击展开常用 CLI 命令示例（打包 / 分权限加密 / 跨包秒搜 / 0.1 秒钥匙管理 / 虚拟盘挂载 / HTTP 直读）</summary>

```bash
# 1. 三挡打包（自动附加 .mzf / .mzb / .mzx，默认均衡档 .mzb + 开启全文索引）
mizar pack ./docs ./src -o backup                  # 均衡档 -> backup.mzb
mizar pack ./media -t fast -o media_fast           # 极速档 -> media_fast.mzf
mizar pack ./game -t extreme -o game_archive       # 极限档 -> game_archive.mzx

# 2. 加密打包（默认全包隐身加密；加 --kdf-high 启用 256 MiB Argon2id 高密级）
mizar pack ./secrets -o vault --encrypt --kdf-high

# 3. 多密码分权限加密（一包多钥匙：主密码看全包，各部门密码仅见授权目录）
mizar pack ./company_project -o delivery --encrypt \
  --scope-key "财务部::finance,public" \
  --scope-key "研发部::src,public"

# 4. 0.1 秒极速换密 & 管理员钥匙环热管理（零数据重压）
mizar passwd vault.mzb
mizar keys list delivery.mzb
mizar keys add delivery.mzb --label "审计组" --scopes "finance,public"
mizar keys reset delivery.mzb --slot 1
mizar keys revoke delivery.mzb --slot 2

# 5. 免解压全文 / 正则秒搜（传单个归档、URL 或整个文件夹即可跨包并行秒搜）
mizar search backup.mzb "验收标准"
mizar search ./all_backups --regex -i "ERR_[0-9]{4}"

# 6. 云端 / NAS / OpenList 免全量下载直读、秒搜与按需单文件提取
mizar ls https://nas.example.com/archive/2026_docs.mzb --http-user admin
mizar search https://nas.example.com/archive/2026_docs.mzb "合同编号"
mizar extract https://nas.example.com/archive/2026_docs.mzb --select docs/contract.docx -d ./out

# 6b. 内置本地 HTTP Range 分享 / 零 NAS 测试服务（实时打印流量节省比例）
mizar serve ./my_archives --port 8765

# 7. Windows 免驱只读虚拟盘挂载（零管理员权限，按回车自动安全卸载）
mizar mount backup.mzb --drive M

# 8. 智能分卷与合卷（生成 .part001.mzb..N，免合并直接 ls / search / extract / mount）
mizar pack ./big_data -o release --split 190M
mizar split backup.mzb --size 50M
mizar ls backup.part001.mzb
mizar merge backup.part001.mzb

# 9. 增量追加、可回溯移除、历史 Diff、整理瘦身与传统格式零落盘转换
mizar append backup.mzb ./new_notes.md
mizar remove backup.mzb logs/old.log
mizar history backup.mzb
mizar diff backup.mzb --from 1 --to 3
mizar compact backup.mzb
mizar convert legacy.zip -o upgraded -t balanced

# 10. 管理 Windows 资源管理器预览窗格与右键菜单（无需管理员权限）
mizar preview register
mizar preview status
mizar preview unregister
```

</details>

---

## 从源码构建与架构

需要 Rust `1.80+`（Windows 支持 MSVC 或 MinGW-w64 `x86_64-pc-windows-gnu`）：

```bash
# 编译全工作区 Release（生成 mizar.exe、mizar-gui.exe）并独立构建纯离线精简版 mizar_preview.dll
cargo build --release --workspace
cargo build --release -p mizar-preview

# 运行全部 36 项单元测试、端到端安全测试、HTTP Range、虚拟盘挂载与多密码隔离测试
cargo test --workspace
```

```text
Mizar/
├── assets/                 # 主应用图标、.mzf/.mzb/.mzx 分档图标与演示动图
├── crates/
│   ├── mizar-format/       # MZAR v1.1 开放二进制格式、KeyRing 编解码与 Zip-Slip 路径净化
│   ├── mizar-crypto/       # Argon2id、XChaCha20-Poly1305 AEAD、分舱密钥封装、BLAKE3 MAC 与 Zeroize
│   ├── mizar-chunk/        # LZ4 / Zstd / LZMA2+BCJ 三档压缩、媒体跳过与行对齐 FastCDC
│   ├── mizar-index/        # UTF-8 Trigram + 中文 CJK Bigram 分桶倒排索引与正则剪枝
│   ├── mizar-core/         # 核心引擎（打包/解压/Office&PDF检索/HTTP Range直读/0.1s钥匙环/跨包搜索/智能分卷/免驱虚拟盘）
│   ├── mizar-cli/          # 单二进制命令行工具 (mizar) 及内置 Range 服务 (mizar serve)
│   ├── mizar-gui/          # Tauri 2 + Win11 Fluent 2 桌面端 (mizar-gui)
│   └── mizar-preview/      # Windows 资源管理器 IPreviewHandler COM 预览窗格与免提权注册
└── docs/
    └── SPEC.md             # MZAR v1.1 开放格式与密码学规范
```

---

## 开源协议

基于 [GNU Lesser General Public License v3.0 (LGPL-3.0-or-later)](LICENSE) 开源（附带完整 [GPL-3.0 原文](COPYING)）：对 Mizar 源码的修改须保持同协议开源，同时允许第三方软件按 LGPL 条款集成调用以共同繁荣 `.mzf / .mzb / .mzx` 开放生态。欢迎提 Issue、PR 与安全审计反馈！
