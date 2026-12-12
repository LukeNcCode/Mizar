<div align="center">

<img src="assets/mizar-icon.png" alt="Mizar Logo" width="128" height="128" />

# Mizar · 开阳星

**极速、安全、支持全包隐身加密与免解压毫秒级全文检索的新一代开源压缩引擎**

[![License: LGPL-3.0](https://img.shields.io/badge/License-LGPL--3.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-Pure%20Rust-orange.svg)](https://www.rust-lang.org/)
[![Format](https://img.shields.io/badge/Format-MZAR%20v1.0-38BDF8.svg)](docs/SPEC.md)
[![Windows](https://img.shields.io/badge/Windows-Explorer%20Preview%20%2B%20GUI-6366F1.svg)](#windows-资源管理器原生集成)

简体中文 | [English](README_EN.md)

</div>

---

**Mizar** 以北斗七星中的目视双星 **开阳星（Mizar & Alcor）** 命名——古人常以能否分辨开阳与辅星检验目力，寓意即使海量文件被致密压缩并严密加密，你依然可以**不拆封、不落盘、毫秒级洞悉包内一切**。

---

## 核心特性

### 1. 三档专属后缀，底层统一开放格式（`MZAR v1.0`）
同一套开放二进制规范（[docs/SPEC.md](docs/SPEC.md)），按场景提供三档独立文件后缀与专属图标，软件自动识别、无脑通吃：

| 后缀 | 挡位 | 核心引擎 | 适用场景 |
| :---: | :--- | :--- | :--- |
| **`.mzf`** | **极速档 (Fast)** | 全核并发 LZ4 + 智能跳过已压缩媒体（音视频/图片） | 大体量素材快速打包、秒级读写 |
| **`.mzb`** | **均衡档 (Balanced · 默认)** | Zstd 均衡压缩 + 同类小文件聚类 + FastCDC 跨文件去重 | 日常办公、代码库、日志归档（体积与速度兼顾） |
| **`.mzx`** | **极限档 (Extreme)** | 16 MiB 固实 LZMA2 + 自动 PE/x86 BCJ 预处理 + 去重 | 极致压缩率（对齐并超越 7z），同时保留单文件按需提取 |

### 2. 默认开启免解压毫秒级全文检索
- 打包时自动构建轻量分桶倒排索引（支持英文/代码 Trigram、中文单/双字 CJK Bigram 与正则表达式剪枝），**无需解压即可毫秒级定位包内命中文件与精确行号**。
- 加密归档输入密码后，**直接在内存中按需解密检索与单文件预览**，硬盘零明文临时文件残留。
- 支持 `--no-index` 按需关闭，换取极限压缩体积。

### 3. 五道安全防线与双模式认证加密
- **双模式加密**：
  - **`FullStealth`（全包隐身，默认）**：连文件名、文件大小、块表和全文搜索索引全部加密，无密码时全包密文香农熵达 `7.999999 / 8.0`，零明文泄漏；
  - **`ContentOnly`（仅加密内容）**：允许免密浏览文件列表，但正文内容与搜索索引全部强制 AEAD 加密。
- **现代密码学栈**：**Argon2id**（标准 64 MiB / 高密级 256 MiB 抗 GPU/ASIC 暴力破解）+ **XChaCha20-Poly1305**（逐块独立 192-bit 随机 Nonce 与 AAD 绑定防调包）+ **BLAKE3 带密钥 MAC**（同时认证文件头参数与快照根，杜绝降级注入与 1-bit 篡改）。
- **运行时防护**：Zip-Slip / NTFS 符号链接与目录联接逃逸拦截、流式 Zip-Bomb 膨胀倍率熔断、128 MiB LZMA2 解码内存上限、256 MiB 窗口化多核解压、以及密钥内存自动清零（`Zeroize`）。详见 [SECURITY.md](SECURITY.md)。

### 4. 尾部增量追加、可回溯移除与空间整理瘦身
- **增量追加（`append`）**：仅向归档尾部追加新增或变动的数据块，未改动文件**零重压**，断电安全且自动保留历史快照。
- **增量移除（`remove`）**：零重压毫秒级提交移除快照（`v(N+1)`），被删文件立即从最新列表与检索中隐藏，但旧快照仍可随时回溯恢复与跨版本 `Diff` 对比。
- **整理瘦身（`compact`）**：原子重写回收已删除文件与过期快照占用的磁盘空间——100% 存活块直接流式拷贝（零重压），仅重排部分失效的固实块，并重建干净索引。

### 5. 传统格式零落盘流式兼容与转换
- 原生支持浏览、预览、安全解压 **`.zip` / `.7z` / `.tar` / `.tar.gz` / `.tgz`**。
- 一键将传统压缩包**零临时文件流式转换**为 `.mzf / .mzb / .mzx`，立刻获得免解压全文秒搜、现代加密与版本快照能力。

### 6. 极简桌面 GUI 与 Windows 资源管理器原生集成
- **`mizar-gui.exe`**：Bandizip 风格的 GPU 加速极简界面，支持拖拽打开/压缩、内置免解压正文与正则搜索条、实时进度弹窗、历史快照时间旅行与 Diff 视图、深浅色主题。
- **Windows 资源管理器右侧预览窗格（`mizar_preview.dll`）**：在资源管理器中按 `Alt+P` 开启右侧预览窗格，单击 `.mzf / .mzb / .mzx` 即可**直接浏览文件列表、输入密码解锁、全文/正则秒搜并原地预览正文**！
- **零管理员权限一键集成**：支持 HKCU 级免提权注册，包含分档彩色文件图标、级联右键压缩/解压/转换菜单，以及基于内容哈希影拷贝的零中断热更新机制。

---

## 快速上手

### 图形界面（Windows）
1. 前往 [Releases](https://github.com/LukeNcCode/Mizar/releases) 下载 **`Mizar-v*-windows-x86_64-setup.exe`** 安装包（推荐，免管理员权限一键安装，自动注册资源管理器预览窗格、右键菜单、三挡文件图标与 `mizar` 命令行 `PATH`）；
2. 也提供绿色便携版 `Mizar-v*-windows-x86_64.zip`，解压后双击 `mizar-gui.exe` 点击右上角 **「启用系统集成」** 即可。

### 命令行（CLI）

```bash
# 1. 压缩打包（自动附加 .mzf / .mzb / .mzx 后缀，默认均衡档 .mzb + 开启全文索引）
mizar pack ./docs ./src -o backup                  # 均衡档 -> backup.mzb
mizar pack ./media -t fast -o media_fast           # 极速档 -> media_fast.mzf
mizar pack ./game -t extreme -o game_archive       # 极限档 -> game_archive.mzx

# 2. 加密打包（默认全包隐身加密；加 --kdf-high 启用 256 MiB Argon2id 高密级口令派生）
mizar pack ./secrets -o vault --encrypt --kdf-high
mizar pack ./docs -o share --encrypt --encrypt-mode content

# 3. 免解压毫秒级全文搜索 & 正则搜索（加密包在内存中无痕解密搜索）
mizar search backup.mzb "关键报错"
mizar search backup.mzb --regex -i "ERR_[0-9]{4}"

# 4. 浏览、单文件秒抽、安全解压与全量完整性校验
mizar ls backup.mzb
mizar cat backup.mzb docs/readme.txt
mizar extract backup.mzb -d ./out
mizar verify backup.mzb

# 5. 增量追加、增量移除、版本历史/Diff 与整理瘦身回收空间
mizar append backup.mzb ./new_notes.md
mizar remove backup.mzb logs/old.log temp_dir      # 瞬时移除，保留历史快照可回溯
mizar history backup.mzb
mizar diff backup.mzb --from 1 --to 3
mizar compact backup.mzb                           # 物理释放已删文件与旧快照空间

# 6. 传统压缩包零临时文件流式转换
mizar convert legacy.zip -o modern -t balanced
mizar convert game.7z -o game_mizar -t extreme

# 7. 管理 Windows 资源管理器预览窗格与右键菜单集成（无需管理员权限）
mizar preview register
mizar preview status
mizar preview unregister
```

---

## 从源码构建

需要 Rust `1.80+`（Windows 下支持 MSVC 或 MinGW-w64 `x86_64-pc-windows-gnu`）：

```bash
# 编译全工作区 Release（生成 mizar.exe、mizar-gui.exe、mizar_preview.dll）
cargo build --release

# 运行全部 23 项单元、端到端安全与防御性密码学测试
cargo test --workspace

# 可选：对任意加密归档执行只读防御性密码学渗透测试（测熵值、明文扫描、Argon2id 抗暴力成本、降级/篡改演练）
# PowerShell:
$env:MIZAR_AUDIT_TARGET="path\to\your.mzx"
cargo test --release -p mizar-core --test defensive_decryption_audit defensive_attack_battery_against_external_archive -- --ignored --nocapture
```

---

## 项目架构

```text
Mizar/
├── assets/                 # 主应用图标与 .mzf/.mzb/.mzx 三挡多尺寸图标
├── crates/
│   ├── mizar-format/       # MZAR v1.0 开放二进制格式、序列化与 Zip-Slip 路径安全净化
│   ├── mizar-crypto/       # Argon2id、XChaCha20-Poly1305 AEAD、BLAKE3 MAC 与 Zeroize
│   ├── mizar-chunk/        # LZ4 / Zstd / LZMA2+BCJ 三档压缩、媒体跳过与行对齐 FastCDC
│   ├── mizar-index/        # UTF-8 Trigram + 中文 CJK Bigram 分桶倒排索引与正则剪枝
│   ├── mizar-core/         # 核心引擎（打包/解压/检索/校验/转换/增量追加移除/瘦身整理）
│   ├── mizar-cli/          # 单二进制命令行工具 (mizar)
│   ├── mizar-gui/          # GPU 加速极简图形界面 (mizar-gui)
│   └── mizar-preview/      # Windows 资源管理器 IPreviewHandler COM 预览窗格与免提权注册
└── docs/
    └── SPEC.md             # MZAR v1.0 开放格式与密码学规范
```

---

## 开源协议

基于 [GNU Lesser General Public License v3.0 (LGPL-3.0-or-later)](LICENSE) 开源（附带完整 [GPL-3.0 原文](COPYING)）：任何对 Mizar 源码的修改须保持同协议开源，同时允许第三方软件按 LGPL 条款集成调用以共同繁荣 `.mzf / .mzb / .mzx` 生态。欢迎提 Issue、PR 与安全审计反馈。
