<div align="center">

<img src="assets/mizar-icon.png" alt="Mizar Logo" width="128" height="128" />

# Mizar · 开阳星

**极速、安全、支持全包隐身加密与免解压毫秒级全文检索的新一代开源压缩引擎**

[![License: LGPL-3.0](https://img.shields.io/badge/License-LGPL--3.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-Pure%20Rust-orange.svg)](https://www.rust-lang.org/)
[![Format](https://img.shields.io/badge/Format-MZAR%20v1.1-38BDF8.svg)](docs/SPEC.md)
[![Windows](https://img.shields.io/badge/Windows-Win11%20GUI%20%2B%20Explorer%20Preview-6366F1.svg)](#windows-资源管理器原生集成)

简体中文 | [English](README_EN.md)

</div>

---

**Mizar** 以北斗七星中的目视双星 **开阳星（Mizar & Alcor）** 命名——古人常以能否分辨开阳与辅星检验目力，寓意即使海量文件被致密压缩并严密加密，你依然可以**不拆封、不落盘、毫秒级洞悉包内一切**。

---

## 核心特性

### 1. 三档专属后缀，底层统一开放格式（`MZAR v1.1`）
同一套开放二进制规范（[docs/SPEC.md](docs/SPEC.md)），按场景提供三档独立文件后缀与专属图标，软件自动识别、无脑通吃：

| 后缀 | 挡位 | 核心引擎 | 适用场景 |
| :---: | :--- | :--- | :--- |
| **`.mzf`** | **极速档 (Fast)** | 全核并发 LZ4 + 智能跳过已压缩媒体（音视频/图片） | 大体量素材快速打包、秒级读写 |
| **`.mzb`** | **均衡档 (Balanced · 默认)** | Zstd 均衡压缩 + 同类小文件聚类 + FastCDC 跨文件去重 | 日常办公、代码库、日志归档（体积与速度兼顾） |
| **`.mzx`** | **极限档 (Extreme)** | 16 MiB 固实 LZMA2 + 自动 PE/x86 BCJ 预处理 + 去重 | 极致压缩率（对齐并超越 7z），同时保留单文件按需提取 |

### 2. 默认开启免解压毫秒级全文检索（单包 & 跨多包全局秒搜，含 Word / Excel / PPT / PDF）
- 打包时自动构建轻量分桶倒排索引（支持英文/代码 Trigram、中文单/双字 CJK Bigram 与正则表达式剪枝），同时原生解析 **`.docx` / `.xlsx` / `.pptx` / `.pdf`** 办公文档正文，**无需解压即可毫秒级定位包内命中文件与精确行号**。
- **跨多包并行全局秒搜**：在 GUI「跨包秒搜」或命令行 `mizar search <文件夹> <关键词>` 中直接扫描整个目录下的所有 `.mzf / .mzb / .mzx`（含 `.001` 分卷），多核并行直读各包索引，毫秒定位目标散落在哪个压缩包的哪一行。
- 加密归档输入密码后，**直接在内存中按需解密检索、无痕文本预览与无痕看图**，硬盘零明文临时文件残留；双击文档或图片还可直接调用本机 Word / Excel / PPT / PDF / 看图软件查看（退出自动清理沙箱）。
- 支持 `--no-index` 按需关闭，换取极限压缩体积。

### 3. 五道安全防线与三模式认证加密（含「一包多钥匙」与 0.1 秒钥匙环热管理）
- **三种加密模式**：
  - **`FullStealth`（全包隐身，默认）**：连文件名、文件大小、块表和全文搜索索引全部加密，无密码时全包密文香农熵达 `7.999999 / 8.0`，零明文泄漏；
  - **`ContentOnly`（仅加密内容）**：允许免密浏览文件列表，但正文内容与搜索索引全部强制 AEAD 加密；
  - **`MultiScope`（多密码分权限 · 一包多钥匙）**：一份压缩包可配置 1 把管理员主密码 + 最多 63 把部门/角色专属密码。输入不同密码仅能解密并看到对应授权目录，共享目录零冗余存储，不同权限域使用独立随机密钥、独立数据块与独立索引，**未授权目录在密码学上完全不可见**。
- **0.1 秒极速换密与钥匙环热管理**：
  - 多密码分权限归档支持 **0.1 秒零数据重写**修改主密码/分域密码、管理员热新增分域钥匙、一键撤销（物理擦除旧尾部字节）与管理员重置遗忘密码，仅重写末尾约 4 KB 钥匙环与 Footer；
  - 单密钥加密归档支持**免解压重压流式 AEAD 换密**，即时更换全新随机盐值与密钥。
- **现代密码学栈**：**Argon2id**（标准 64 MiB / 高密级 256 MiB 抗 GPU/ASIC 暴力破解）+ **XChaCha20-Poly1305**（逐块独立 192-bit 随机 Nonce 与 AAD 绑定防调包）+ **BLAKE3 带密钥 MAC**（同时认证文件头参数、分舱密文与快照根，杜绝降级注入与 1-bit 篡改）。
- **运行时防护**：Zip-Slip / NTFS 符号链接与目录联接逃逸拦截、流式 Zip-Bomb 膨胀倍率熔断、128 MiB LZMA2 解码内存上限、256 MiB 窗口化多核解压、以及密钥内存自动清零（`Zeroize`）。详见 [SECURITY.md](SECURITY.md)。

### 4. 尾部增量追加、可回溯移除与空间整理瘦身
- **增量追加（`append`）**：仅向归档尾部追加新增或变动的数据块，未改动文件**零重压**，断电安全且自动保留历史快照。
- **增量移除（`remove`）**：零重压毫秒级提交移除快照（`v(N+1)`），被删文件立即从最新列表与检索中隐藏，但旧快照仍可随时回溯恢复与跨版本 `Diff` 对比。
- **整理瘦身（`compact`）**：原子重写回收已删除文件与过期快照占用的磁盘空间——100% 存活块直接流式拷贝（零重压），仅重排部分失效的固实块，并重建干净索引。

### 5. 云端 / NAS / HTTP 免全量下载直读与秒搜
- 支持直接打开任意支持 HTTP `Range` 的网络直链（**群晖/威联通/飞牛 NAS、WebDAV、Alist、OSS / COS / R2 / S3 预签名链接、GitHub Release**），自动读取 Windows 系统代理（局域网与 `localhost` 自动直连），仅用 2 次极小分片请求即可秒开目录，全程无需下载完整压缩包。
- 内置 32 MiB 内存 LRU 块缓存、ETag 一致性防篡改校验与跨域名 302 重定向凭据隔离（Basic Auth / Bearer Token 绝不泄漏给第三方 CDN）；与 **Office/PDF 免解压搜索**、**无痕看图** 及 **多密码分权限** 完美叠加（同一链接发给不同部门，各自只拉取并解密自己授权的目录）。
- 内置一键测试与局域网分享服务 **`mizar serve`**：无需 NAS 硬件即可在本地零成本演练免下载秒搜并实时查看流量节省百分比。

### 6. 智能分卷与免合并直读（`.part001.mzb` 等，兼容 `.001`）
- 打包或右键工具中可按常用场景（邮箱 `50M` / 微信 `190M` / GitHub Release `1.9G` / FAT32 `3.9G` / 自定义）一键切分为 `.part001.mzb .. .part00N.mzb` 分卷，**每一卷均保留 Mizar 专属后缀与挡位图标**，绝不与其他压缩软件冲突。
- **免合并直接操作**：双击任意分卷即可直接浏览目录、全文秒搜、单文件提取、校验或挂载虚拟盘，无需先合并成完整大包（同时向下兼容 `.mzb.001` 格式）。

### 7. Windows 原生免驱只读虚拟盘挂载（如 `M:\`）
- 基于 Windows 10/11 内置云文件过滤引擎（`cldapi.dll` / `cldflt.sys`）与用户态盘符映射，**无需管理员权限、无需安装 Dokany / WinFsp 等任何第三方驱动**，一键将本地包、分卷包、多密码加密包乃至网络直读包挂载为只读虚拟盘符 `M:\`。
- 任意外部程序（Word、播放器、IDE、资源管理器）在 `M:\` 中读取文件时才按块内存解密，**硬盘零全量解压占用**，切包或关闭软件自动安全卸载零残留。

### 8. 传统格式零落盘流式兼容、打包与右键集成
- 原生支持浏览、预览、安全解压、打包及右键快捷压缩/解压 **`.zip` / `.7z` / `.tar` / `.tar.gz` / `.tgz`**。
- 一键将传统压缩包**零临时文件流式转换**为 `.mzf / .mzb / .mzx`，立刻获得免解压全文秒搜、现代加密与版本快照能力。

### 9. Win11 原生风桌面 GUI 与 Windows 资源管理器集成
- **`mizar-gui.exe`**：基于 **Tauri 2** 构建的 Windows 11 原生资源管理器风格桌面端，支持拖拽文件夹到桌面图标直接压缩、可展开/收起的次级目录树、**打开网络归档（HTTP / WebDAV）**、**跨多包全局秒搜**、**免驱虚拟盘挂载**、**0.1 秒钥匙环热管理**、智能分卷/合卷、免解压搜正文（含 Office/PDF）、纯内存无痕看图、双击调用本机办公软件、历史快照与 Diff 视图、系统深浅色联动。
- **Windows 资源管理器右侧预览窗格（`mizar_preview.dll`）**：在资源管理器中按 `Alt+P` 开启右侧预览窗格，单击 `.mzf / .mzb / .mzx` 即可**纯只读零落盘浏览文件列表、输入主密码或分域钥匙解锁、全文/正则秒搜并原地预览文本**！
- **零管理员权限一键集成**：支持 HKCU 级免提权注册，包含分档彩色文件图标、支持 Mizar 与传统 `.zip/.7z/.tar.gz` 的级联右键压缩/解压/转换菜单，以及基于内容哈希影拷贝的零中断热更新机制。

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

# 2b. 多密码分权限加密（一个包，多把钥匙：主密码看全包，各部门密码仅见授权目录）
mizar pack ./company_project -o delivery --encrypt \
  --scope-key "财务部::finance,public" \
  --scope-key "研发部::src,public"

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

# 7. 云端 / NAS / HTTP 免全量下载直读与秒搜（直接把本地路径换成 URL）
mizar ls https://nas.example.com/archive/2026_docs.mzb --http-user admin
mizar search https://nas.example.com/archive/2026_docs.mzb "验收标准"
mizar extract https://nas.example.com/archive/2026_docs.mzb --select docs/contract.docx -d ./out

# 7b. 本机零成本演练 / 局域网分享（无需 NAS 硬件，自带实时流量统计）
mizar serve ./my_archives --port 8765

# 8. 跨多包并行全局秒搜（直接传入目录即可并行扫描其下全部 Mizar 归档与 .001 分卷）
mizar search ./all_backups "合同编号"

# 9. 智能分卷与合卷（切分为 .part001..N，每卷保留专属图标且支持免合并直接 ls/search/extract/mount）
mizar pack ./big_data -o release --split 190M
mizar split backup.mzb --size 50M
mizar ls backup.part001.mzb
mizar merge backup.part001.mzb

# 10. 0.1 秒极速换密与多密码分权限钥匙环热管理（零数据重压）
mizar passwd vault.mzb
mizar keys list delivery.mzb
mizar keys add delivery.mzb --label "审计组" --scopes "finance,public"
mizar keys revoke delivery.mzb --slot 2
mizar keys reset delivery.mzb --slot 1

# 11. Windows 免驱只读虚拟盘挂载（零管理员权限、按需内存解密、Ctrl+C 自动安全卸载）
mizar mount backup.mzb --drive M

# 12. 管理 Windows 资源管理器预览窗格与右键菜单集成（无需管理员权限）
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

# 运行全部单元、端到端安全、多密码隔离与防御性密码学测试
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
│   ├── mizar-format/       # MZAR v1.1 开放二进制格式、KeyRing 编解码与 Zip-Slip 路径净化
│   ├── mizar-crypto/       # Argon2id、XChaCha20-Poly1305 AEAD、分舱密钥封装、BLAKE3 MAC 与 Zeroize
│   ├── mizar-chunk/        # LZ4 / Zstd / LZMA2+BCJ 三档压缩、媒体跳过与行对齐 FastCDC
│   ├── mizar-index/        # UTF-8 Trigram + 中文 CJK Bigram 分桶倒排索引与正则剪枝
│   ├── mizar-core/         # 核心引擎（打包/解压/Office&PDF 文档检索/多密码隔离/校验/转换/增量快照/瘦身整理）
│   ├── mizar-cli/          # 单二进制命令行工具 (mizar)
│   ├── mizar-gui/          # Tauri 2 + Win11 原生风桌面端 (mizar-gui)
│   └── mizar-preview/      # Windows 资源管理器 IPreviewHandler COM 预览窗格与免提权注册
└── docs/
    └── SPEC.md             # MZAR v1.1 开放格式与密码学规范
```

---

## 开源协议

基于 [GNU Lesser General Public License v3.0 (LGPL-3.0-or-later)](LICENSE) 开源（附带完整 [GPL-3.0 原文](COPYING)）：任何对 Mizar 源码的修改须保持同协议开源，同时允许第三方软件按 LGPL 条款集成调用以共同繁荣 `.mzf / .mzb / .mzx` 生态。欢迎提 Issue、PR 与安全审计反馈。
