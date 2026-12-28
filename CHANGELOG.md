# Changelog

All notable changes to **Mizar** will be documented in this file.

## [0.2.5] - 2026-12-28

### 中文更新说明

这是一次专门围绕 **v0.2.4 新增功能做深度代码审计后的安全与稳定性修复版**。重点给自动更新加上了离线数字签名，彻底把第三方国内镜像变成“只负责提速、改不了包”的纯中转通道，同时修掉了安装升级、跨平台拖出解压、Unix 密码库和设置页里的一批边界问题。建议所有 `v0.2.4` 用户直接通过「设置 → 更新与加速」一键升级。

#### 安全加固
- **离线 Ed25519 发布签名**：更新清单 `latest.json` 现在自带独立的 `latest.json.sig` 离线签名，客户端内置公钥本地验签。就算直连不上 GitHub、完全走国内第三方镜像节点，也能在数学上确保安装包没被篡改；遇到未签名或校验不通过的节点会直接拦截，不再静默安装。
- **更新通道防绕过与防投毒**：收严了 GitHub 源站白名单和跳转校验，加入 DNS 解析后公网 IP 二次校验（防 DNS 重绑定 SSRF），彻底拦截预发布版被误当成正式版推送，以及 CLI 下载时的文件名路径穿越与未确认降级。
- **安装器与代理细节加固**：Windows 便携版更新改为调用 `System32` 下的绝对路径 `powershell.exe` 防止同目录劫持；更新下载支持 `NO_PROXY` 和 `SOCKS5` 代理，不再对 HTTPS 误读 `HTTP_PROXY`，并加上慢速连接看门狗防止卡死。

#### 稳定性与体验修复
- **更新弹窗更跟手**：下载进度改为原地局部刷新，不再每 80ms 整页重建弹窗，彻底解决下载时取消按钮点不动、更新日志滚动跳回顶部和进度条卡顿的问题；下载中锁定弹窗关闭与快捷键，切加速节点后立即刷新缓存不再串节点。
- **安装升级更稳当**：
  - Windows 安装版去掉了非管理员会报错的 `restartreplace`，改为先改名再替换被资源管理器占用的 `mizar_preview.dll`；静默自动更新不再覆盖你的右键菜单自定义设置，也不会反复删建桌面快捷方式，并会自动清理历史遗留的开始菜单旧项。
  - Windows 便携版升级脚本改为按文件事务式替换，遇到核心文件占用失败会自动回滚，不会留下半新半旧的损坏目录；自动清理临时目录增加了 15 分钟宽限期，避免误删还在安装中的更新包或 `.dmg` / `.deb`。
  - Linux AppImage 升级前严格核对运行环境并在重启前清洗旧 FUSE 环境变量，避免重启崩溃。
- **macOS / Linux 密码库与拖出解压修复**：
  - 修复了钥匙串 / Secret Service 临时锁定时解密流程可能覆盖主密钥或卡死启动的问题，改为启动懒加载 + 2.5 秒超时 + 原子防覆盖建档。
  - macOS / Linux 拖出解压加上防重入和超时保护，避免偶发死锁锁死拖入拖出；Windows 拖出支持跨子目录搜索结果，且提取期间松开鼠标不会误投放到其他窗口；拖出临时目录不再在关闭软件瞬间被删掉打断文件管理器复制。
- **界面打磨**：修复 820px 窄窗下工具栏挤压溢出、浅色模式选中最快节点标签融色、状态文字对比度和按住 `Shift`/`Ctrl` 多选误触发拖出的问题。

---

### English Release Notes

A focused **security and stability hardening release** following a full code audit of v0.2.4's auto-updater, acceleration mirrors, installers, Unix password vault, and native drag-out extraction. Existing `v0.2.4` users can upgrade in one click via **Settings → Updates & Mirrors**.

#### Security Hardening
- **Offline Ed25519 Release Signing**: Every stable release now publishes a detached `latest.json.sig` signed with an offline Ed25519 key and verified locally against the embedded public key. Third-party acceleration mirrors act strictly as untrusted transport relays; tampered or unsigned mirror responses are blocked from automatic installation.
- **Updater Origin, SSRF & CLI Hardening**: Tightened GitHub origin and redirect checks, added post-DNS public-IP resolution checks to block DNS rebinding SSRF, prevented prerelease tags from being promoted to stable updates, and added asset filename sanitization plus downgrade guards (`--force`) in `mizar update`.
- **Installer & Proxy Hardening**: Windows portable updates now resolve the absolute `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe` path to prevent search-order hijacking; added `NO_PROXY` and `SOCKS5` proxy support plus slowloris transfer watchdogs.

#### Stability & UX Fixes
- **Smooth Update UI**: Switched 80ms update progress events to in-place DOM patching so the Cancel button stays responsive, release notes keep scroll position, and progress transitions animate smoothly. Locked modal dismissal/shortcuts during active downloads and invalidated cached checks immediately when switching mirrors.
- **Cleaner Upgrades Across All Platforms**:
  - Windows Installer now renames locked `mizar_preview.dll` in place (works without admin rights), preserves custom right-click menu preferences during silent updates, avoids recreating existing desktop shortcuts on in-place upgrades, and cleans up legacy Start Menu shortcuts.
  - Windows Portable updater uses transactional file replacement with rollback on core binary failures; temp cleanup now uses a 15-minute grace period so active installers and manual `.dmg`/`.deb` packages are never prematurely deleted.
  - Linux AppImage updater validates `$APPIMAGE`/`$APPDIR`, preserves permissions, and scrubs dying FUSE mount environment variables before relaunching.
- **Unix Vault & Drag-Out Reliability**:
  - Made `unix_vault::unprotect()` strictly read-only so a locked Keychain/Secret Service can never overwrite the master key; added 2.5s bounded subprocess timeouts, deferred vault startup loading, and non-destructive `.vault.key` creation.
  - Added atomic re-entry guards and bounded timeouts for macOS/Linux drag-out, Windows mouse-release & single-level PIDL guards for multi-folder search results, and delayed drag-temp cleanup so file managers finish async copies cleanly.
- **UI Polish**: Fixed 820px narrow toolbar overflow, Light-mode selected mirror badge contrast, WCAG AA contrast on update status cards, and modifier-key (`Shift`/`Ctrl`/`Cmd`) multi-select accidentally starting drag-out.

## [0.2.4] - 2026-12-26

### 中文更新说明

这版主要把大家呼声最高的几个日常功能一口气补齐了，顺手加上了自动更新、国内加速节点和 AI / MCP 支持，也把 macOS 和 Linux 缺失的桌面功能拉齐到了和 Windows 一致。

#### 新功能
- **设置中心 & 自定义右键菜单**：把顶栏的语言切换改成了统一的「设置」（`Ctrl+,` / `Cmd+,`），深浅色 / 跟随系统主题、界面语言、密码库、右键菜单和更新全归拢在一起。Windows 下可以按自己的习惯逐项勾选右键菜单，选中压缩包时也能隐藏「压缩」选项。
- **智能解压**：包里只有 1 个文件或 1 个文件夹时直接解到当前目录；有多个零散文件时自动新建同名文件夹，不会把桌面解得一团乱。GUI、右键菜单、CLI（`mizar extract --smart`）和 MCP 都支持。
- **带密码压缩 `.zip` / `.7z` & 密码记忆**：新建压缩包和右键「压缩到...」里都能给 `.zip`（支持兼容系统资源管理器的 ZipCrypto，以及 AES-256）和 `.7z`（AES-256 + 文件名加密）设密码了。本地加了系统级加密密码库（Windows 用 DPAPI、macOS 用钥匙串、Linux 用密钥环），打开加密包时会自动试记过的密码，也能在设置里随时查看或清理。
- **更多格式预览 & 更全的文件信息**：新增 `.apk`、`.apks`、`.aab`、`.jar`、`.war`、`.ear`、`.ipa`、`.epub`、`.cbz`、`.cbr`、`.xpi`、`.crx`、`.whl`、`.nupkg`、`.vsix` 以及 `.tar.xz` / `.tar.zst` 预览和提取，哪怕后缀改错了也能按文件头认出来。文件列表、右侧信息栏和 Windows `Alt+P` 预览窗格都补齐了原始大小、压缩后大小、修改日期、CRC-32 / BLAKE3 校验值（可一键复制）、备注和附加信息。
- **自动更新 & 国内加速节点**：设置里新增「更新与加速」页，不管旧版本落后几代都能一步升到最新版。内置 6 个国内 / 香港加速节点 + 一键测速选最快 + 断线自动切换，也支持填自己的 HTTPS 加速地址；下载完会强制校验 SHA-256，Windows 安装版 / 便携版和 Linux AppImage 升级完会自动重启。CLI 也加上了 `mizar update`。
- **macOS & Linux 桌面功能对齐**：macOS（AppKit）和 Linux（GTK3）现在也能直接从文件列表把文件拖出到桌面或文件管理器解压了，同时补齐了系统加密密码库和启动时的深浅色主题跟随。
- **原生 MCP 服务 & Agent CLI**：命令行补齐了 `--json` 输出、分页、行数切片和内存直读 Office / PDF，支持直接打 `.zip` / `.7z` / `.tar.gz` 和保留密码转换格式。内置 `mizar mcp`（stdio）可直接接 Claude / Cursor 等 AI 工具，默认只读沙箱，带多密钥权限隔离和远程 HTTP 按需读取。
- **未解锁时操作更顺手**：浏览未解锁的加密包时，直接点解压、预览或搜索会先弹窗输密码，输完后自动接着执行刚才的操作，不用重新点第二遍，当前目录和勾选状态也会保留。

#### 修复与安全加固
- 修复了 MCP 远程 URL 隔离、路径沙箱穿越、Windows 设备名 / ADS 流校验和 JSON-RPC 参数类型检查等一批边界问题。
- 加固了 `mizar serve`（限制并发连接与请求头大小、修复认证计时侧信道和 IPv6 绑定）。
- 重写了 Windows 预览窗格 COM 宿主对象生命周期（改用引用计数），消除了快速切换文件时偶发的悬垂引用崩溃。
- 给流式 ZipCrypto 写入加上了源文件变动二次校验，清理了加密流对象销毁后的内存密钥残留，并抹除了日志、报错和最近记录里的 URL 账号与 Token。
- 修复了部分系统下跟随深浅色主题不同步、密码库写入失败未报错以及表情符号搜索高亮偏移的问题。

---

### English Release Notes

This release rounds out the most requested desktop features, adds built-in auto-update with Mainland China mirrors, brings macOS and Linux desktop parity with Windows, and introduces native AI / MCP support.

#### What's New
- **Settings Center & Custom Context Menu**: Replaced the standalone language button with a unified **Settings** dialog (`Ctrl+,` / `Cmd+,`) covering Light / Dark / Follow System themes, languages, saved passwords, updates, and per-item Windows Explorer context menu toggles (including hiding "Compress" on archive files).
- **Smart Extract**: Single top-level item extracts straight into the target folder; multiple items automatically extract into an archive-named subfolder across GUI, context menu, CLI (`mizar extract --smart`), and MCP.
- **Password-Protected `.zip` / `.7z` Packing & Password Vault**: Pack encrypted `.zip` (Explorer-compatible ZipCrypto or AES-256) and `.7z` (AES-256 with encrypted filenames) from both New Archive and right-click Compress. Added an OS-encrypted local password vault (Windows DPAPI, macOS Keychain, Linux Secret Service) with auto-unlock and full management in Settings.
- **17+ Extra Container Formats & 6-Column Metadata**: Preview, extract, and convert `.apk`, `.apks`, `.aab`, `.jar`, `.war`, `.ear`, `.ipa`, `.epub`, `.cbz`, `.cbr`, `.xpi`, `.crx`, `.whl`, `.nupkg`, `.vsix`, `.tar.xz`, and `.tar.zst` (with magic-byte sniffing). Added Raw Size, Packed Size, Modified Date, one-click-copy CRC-32 / BLAKE3, Comment, and Extra Info columns in the file table, Inspector, and Windows `Alt+P` Preview Pane.
- **One-Click Auto-Update & China Acceleration Mirrors**: Jump directly from any older release to the latest stable version with mandatory SHA-256 verification. Includes 6 built-in acceleration mirrors, parallel latency benchmarking, automatic failover, custom HTTPS mirror support, automatic relaunch (Windows Installer, Windows Portable, Linux AppImage), and `mizar update` in CLI.
- **macOS & Linux Desktop Parity**: Added native drag-out extraction on macOS (AppKit `NSDraggingSession`) and Linux (GTK3 `text/uri-list`), OS-encrypted password vault, and native dark-mode startup detection.
- **Native MCP Server & Agent-Friendly CLI**: Added `--json`, pagination/line slicing, in-RAM Office/PDF reading, legacy packing, and `mizar mcp` (stdio) with read-only path sandboxing, MultiScope isolation, and opt-in `--allow-extract` / `--allow-write`.
- **Unlock-and-Continue UX**: Triggering extract, preview, search, verify, or mount on a locked archive now asks for the password before opening OS file pickers and automatically resumes the action once unlocked.

#### Fixes & Hardening
- Hardened MCP pinned-remote isolation, path jails (symlinks, reparse points, ADS, Windows reserved names), and strict JSON-RPC parameter validation.
- Hardened `mizar serve` against connection floods, oversized headers, timing-leaky auth, and IPv6 bind failures.
- Switched `mizar-preview` COM host state to reference-counted `Rc` with destroyed guards to eliminate STA re-entrancy UAF on `WM_NCDESTROY`.
- Added Pass-2 CRC/length verification for streaming ZipCrypto, zeroization on crypto writers, and URL credential/token scrubbing across errors and recent history.
- Fixed live OS theme tracking, password-vault error propagation, and UTF-16 surrogate-pair search snippet highlighting.

## [0.2.3] - 2026-12-15

### 中文更新说明

这版把 macOS 和 Linux 的桌面端正式带出来了，补上了大家最常问的 RAR 解压和跨格式转换，还把 Windows 右键操作改轻了很多。

#### 新功能
- **macOS & Linux 桌面端上线**：新增 macOS 通用版（`.dmg`，同时支持 Apple Silicon 和 Intel）以及 Linux 桌面端（`.deb` / `.AppImage`），适配了 macOS 文件打开关联和 `Cmd` 快捷键。Linux 命令行版改成了 musl 全静态编译，不用折腾 glibc / OpenSSL 依赖，下载就能跑。
- **纯 Rust 读取解压 RAR**：支持读取、内存预览、单文件/整包解压以及转换 RAR4 / RAR5（包括带密码的 `.rar`），同样带有路径穿越和压缩炸弹拦截。
- **全格式互转 & 自动保留密码**：右键和主界面都加上了「转换格式...」，支持 `.mzf / .mzb / .mzx / .zip / .7z / .tar.gz` 互相转换（也能从 `.rar` 转出）。加密包转成支持加密的目标格式时会自动沿用原密码，转成明文 `.tar.gz` 前会弹出提醒。
- **右键改用紧凑小窗**：右键快速解压 / 压缩 / 转换不再拉起整个主窗口，只弹一个小进度窗；右键新增「解压到...」和「压缩到...」，右键现有压缩包时会自动隐藏「用 Mizar 压缩」。
- **桌面操作顺手度**：Windows 端支持直接把文件列表里的项目拖到桌面或资源管理器解压；加上了表头点击排序、`Shift` 连选、`Ctrl/Cmd+A` 全选、方向键浏览，以及重启后记住窗口大小和位置。
- **中文安装向导 & 统一图标**：Windows 安装程序补齐了简体中文界面，`.mzf / .mzb / .mzx` 文件图标统一换成主程序图标，视觉更干净。

#### 修复与改进
- **解压失败自动扫尾**：输错密码、包损坏或触发炸弹拦截时，会自动清理本次刚解出来的半成品文件和空目录，不会动目录里原有的文件。
- 修复 Windows 11 标题栏颜色偶发和软件深浅色不一致的问题，消除了构建时的重复 manifest 链接警告。
- 补齐后端错误提示、弹窗进度和 Windows 预览窗格的 4 语言翻译。
- 修复了格式转换输错密码重试、超大传统包中转转换丢失顶层目录名、高分屏窗口尺寸记忆以及临时目录权限等审计发现的问题。

---

### English Release Notes

This release introduces desktop builds for macOS and Linux, adds pure-Rust RAR support and cross-format conversion, and makes Windows right-click actions much lighter.

#### What's New
- **macOS & Linux Desktop GUI + Static Linux CLI**: Shipped Universal macOS (`.dmg`) and Linux (`.deb` / `.AppImage`) desktop bundles with native macOS file-open and `Cmd` shortcuts. Switched Linux CLI to fully static `x86_64-unknown-linux-musl` builds with zero shared-library dependencies.
- **Pure-Rust RAR4 / RAR5 Support**: Browse, preview in RAM, extract, and convert `.rar` archives (including password-protected ones) with Zip-Slip and Zip-Bomb protection.
- **Format Conversion with Password Preservation**: Added **Convert Format...** to both the context menu and main window across `.mzf / .mzb / .mzx / .zip / .7z / .tar.gz` (plus reading from `.rar`). Keeps original passwords automatically when converting between encrypted formats and warns before writing plaintext `.tar.gz`.
- **Compact Context-Menu Mini-UI**: Right-click actions now open a compact dialog instead of the full window, with new **Extract to...** and **Compress to...** options and automatic hiding of **Compress with Mizar** on existing archives.
- **Desktop UX**: Added Windows OLE drag-out extraction, sortable table columns, full keyboard selection/navigation, and persistent window size/position across restarts.
- **Bilingual Installer & Unified Icons**: Added Simplified Chinese to the Windows installer and unified `.mzf / .mzb / .mzx` file icons to use the main app icon.

#### Fixes
- Added atomic rollback cleanup when extraction fails, hits a wrong password, or triggers a security block (without touching pre-existing files).
- Fixed Windows 11 DWM titlebar theme mismatch on startup and cleaned up MinGW resource manifest warnings.
- Completed 4-language backend and Preview Pane localization, plus code-audit fixes for conversion password retries, >512 MiB staging, HiDPI window bounds, and Unix temp directory permissions.

## [0.2.2] - 2026-12-14

### 中文更新说明

这版主要补上了文档站、换了更清爽的图标，并把压缩炸弹和假压缩包的报错弹窗做清楚了。

#### 更新内容
- **安全与损坏包专属提醒弹窗**：遇到压缩炸弹、套壳改后缀的假压缩包、恶意路径或校验失败时，会弹出醒目的提示框直接说明原因，不再只报一行看不懂的错误。
- **中英双语文档站上线**：上线了 VitePress 文档站（https://lukenccode.github.io/Mizar/），覆盖快速上手、远程 HTTP / 网盘认证、全文搜索、虚拟盘、加密和 CLI 用法；软件顶栏和远程链接弹窗里都加了直达文档按钮。
- **新图标 & 更自然的中文措辞**：更换了扁平几何风格的新版应用图标与文件图标；中文界面统一把「归档 / 封存」改回了更顺口的「压缩包」。
- **右键操作完自动关闭**：从资源管理器右键触发的快捷解压、压缩和转换完成后会自动退出窗口，不再留个空窗在桌面上。

#### 修复与加固
- 新增文件头魔数识别（ZIP / GZIP / 7z / RAR / XZ / Zstd / MZAR / HTML 等），损坏或改错后缀的压缩包会直接指出真实格式问题，不再误报「路径无效」。
- 收紧了 ZIP / 7z / TAR / TAR.GZ 的流式解压体积上限，中断时自动清理残余文件，并增加了重叠条目型 ZIP 炸弹检测。

---

### English Release Notes

This release adds the bilingual documentation site, refreshes the app icons, and introduces clear alerts for zip bombs and malformed archives.

#### What's New
- **Security & Malformed-Archive Alert Modal**: Added clear warning dialogs for zip bombs, corrupted/mislabeled files, blocked paths, and integrity failures across all 4 languages in Light and Dark themes.
- **Bilingual Documentation Site**: Launched the VitePress docs site (https://lukenccode.github.io/Mizar/) with toolbar and remote-auth help links built right into the app.
- **Refreshed Icons & Cleaner Copy**: Updated app and `.mzf / .mzb / .mzx` icons to the clean geometric Mizar mark and updated Chinese UI wording to 「压缩包」.
- **Auto-Close Context Menu Tasks**: Explorer right-click quick actions now close automatically when finished (keeping the window open on security alerts).

#### Fixes & Hardening
- Added magic-byte sniffing so truncated or mislabeled archives report the actual format mismatch instead of a generic path error.
- Tightened per-stream extraction caps across ZIP, 7z, TAR, and TAR.GZ with automatic partial-file cleanup and overlapping-entry ZIP bomb detection.

## [0.2.1] - 2026-12-14

### 中文更新说明

这版把桌面界面彻底翻新了一遍，换上了四语言支持，还把 `.mzx` 和 `.7z` 的压缩速度与大文件内存占用狠狠优化了一波。

#### 更新内容
- **三栏桌面界面重构**：顶栏压缩成干净的单行工具栏（缩到 `820×520` 也不换行），中间集成文件名 / 正文 / 正则 / 大小写搜索框，右侧信息栏直接展示选中文件操作、压缩率概览和常用工具；深浅色配色重调，去掉了生硬的 Emoji 改用矢量图标。
- **四语言 & 外置语言包**：内置简体中文、繁体中文、英文和日语，也支持自己放 JSON 语言包热加载，不需要重新编译。
- **7-Zip 汇编微内核提速**：集成公有领域的 7-Zip LZMA/LZMA2 C 与 x86-64 汇编内核（Windows 走汇编，macOS/Linux 自动回退 C），明显加快 `.mzx` 压缩和 `.7z` 写入，同时 100% 兼容标准 `liblzma`。
- **大文件低内存流式读写**：改掉了整文件读进内存的老写法，打包、追加、写 `.7z` 和 256 MiB 以上大文件解压全部走流式窗口，内存占用稳得很。

#### 修复与加固
- 给倒排索引和 Zstd 解压加上了严格上限，防止恶意构造的文件把内存撑爆。
- 限制了内置双击直接打开的文件白名单，拦截可执行文件、脚本和带宏 Office 文档，防止误点中招。
- 加固了虚拟盘挂载退出清理、预览窗格流读取边界，修复了系统集成开关点击后状态不立刻刷新的小 Bug，统一全站品牌名为 **Mizar**。

---

### English Release Notes

This release overhauls the desktop layout, adds 4 built-in languages, and speeds up `.mzx` / `.7z` compression while cutting memory usage on large files.

#### What's New
- **3-Column Desktop UI**: Rebuilt the Tauri 2 layout around a single-row 48px toolbar (stays clean down to `820×520`), inline `Content / .* / Aa` search, 4-column file table, and right-hand Inspector, with updated Light/Dark palettes and crisp vector icons.
- **4 Languages & External JSON Locales**: Added built-in English, Simplified Chinese, Traditional Chinese, and Japanese plus hot-reloadable external JSON translation files.
- **7-Zip Native ASM/C Microkernel**: Integrated public-domain 7-Zip LZMA/LZMA2 C and x86-64 MASM routines for faster `.mzx` and `.7z` writing while staying 100% compatible with `liblzma`.
- **Low-Memory Streaming Engine**: Replaced whole-file RAM buffering with bounded-memory streaming across packing, incremental append, `.7z` creation, and 256 MiB+ extraction.

#### Fixes & Hardening
- Added strict deserialization and decompression bounds to block crafted OOM and zip-bomb payloads.
- Added a safe allowlist for double-click native open (blocking executables, scripts, and macro-enabled Office files) and hardened virtual-drive cleanup and Preview Pane bounds.
- Fixed the Inspector shell-integration toggle not refreshing immediately and unified branding as **Mizar**.

## [0.2.0] - 2026-12-13

### 中文更新说明

这是 Mizar 成型的一个大版本：桌面端升级到 Tauri 2，一次性加上了远程 HTTP 直读、一包多密码、免解压搜 Word/Excel/PPT/PDF、免驱虚拟盘和免合并分卷直读。

#### 新功能
- **网盘 / NAS HTTP 远程直读**：直接贴入 `http://` 或 `https://` 链接（NAS、WebDAV、OpenList/Alist、对象存储直链等），靠 HTTP Range 按需拉取，不用下载整包就能看目录、搜文档、预览图片或单提某个文件；支持自动读取 Windows 系统代理，还内置了本地共享测试命令 `mizar serve`。
- **一包多密码权限隔离（MZAR v1.1）**：一个压缩包可以配 1 把管理员主钥匙 + 最多 63 把子钥匙，不同人用不同密码打开只能看到各自被授权的目录，未授权文件连文件名都加密不可见。
- **免解压搜 Office / PDF 正文**：搜索不再只支持纯文本和代码，`.docx`、`.xlsx`、`.pptx` 和 `.pdf` 也会自动建索引并在内存中检索，不用先解到硬盘。
- **免驱只读虚拟盘（Windows）**：无需管理员权限，也不装第三方驱动（用 Windows 自带 Cloud Files API），就能把本地、分卷、加密甚至远程 HTTP 压缩包直接挂成只读盘符（比如 `M:\`），打开文件时按需在内存里解密。
- **不重压改密 & 钥匙管理**：支持原地改密码、增删子钥匙和管理员重置子钥匙密码（`mizar passwd` / `mizar keys`），不用把数据块全部重新压一遍。
- **跨包并行搜索**：直接对整个文件夹里的多个 Mizar 压缩包（含分卷）一键并发搜正文（`mizar search <目录>` / 界面「多包搜索」）。
- **智能分卷 & 免合并直读**：分卷命名保留 `.part001.mzb` 后缀，双击任意分卷就能直接浏览、搜内容、提取甚至挂虚拟盘，不用先把分卷合起来。
- **内存看图 & 原生双击预览**：图片直接在内存里预览不落盘；双击 Office / PDF 会放到自动清理的临时沙箱里用系统程序打开。
- **Tauri 2 Fluent 桌面界面**：界面换成 Windows 11 风格，补齐了右键直接解压/压缩传统 `.zip / .7z / .tar.gz`。

#### 修复
- Windows 预览窗格严格以零落盘只读运行，消除了低权限进程下的 Word 权限弹窗。
- 修复了工作线程调用系统默认程序打开文件的 COM 初始化问题，以及非管理员启动清理残留临时目录的问题。

---

### English Release Notes

A major milestone upgrading the desktop app to Tauri 2 and introducing HTTP Range remote reading, multi-key encryption, Office/PDF search, zero-driver virtual drives, and zero-merge split volumes.

#### What's New
- **HTTP Range Remote Direct-Read**: Open `http://` / `https://` archives (NAS, WebDAV, OpenList/Alist, object storage) without downloading the full file — browse, search, preview images, or extract single files on demand, with automatic Windows proxy detection and built-in `mizar serve`.
- **Multi-Key Per-Scope Encryption (`MZAR v1.1`)**: One archive with 1 Master key and up to 63 scoped keys; each password decrypts only its authorized folders while hiding unauthorized filenames and data cryptographically.
- **Zero-Extract Office & PDF Search**: Indexes and searches `.docx`, `.xlsx`, `.pptx`, and `.pdf` in memory alongside plain text and code.
- **Zero-Driver Read-Only Virtual Drive (Windows)**: Mount local, split, encrypted, or remote archives as a native read-only drive letter (`M:\`) via Windows Cloud Files API — no admin rights or kernel drivers needed.
- **In-Place Key Management**: Rotate passwords, add/revoke scoped keys, or reset forgotten scoped passwords without recompressing data (`mizar passwd`, `mizar keys`).
- **Cross-Archive Parallel Search & Zero-Merge Split Volumes**: Search entire folders of archives in parallel, and split/read `.part001.<ext>` volumes directly without merging first.
- **In-RAM Image Viewer, Native Preview & Tauri 2 UI**: Zero-disk image preview, auto-cleaned native double-click preview for documents, Fluent 2 desktop UI, and right-click context menu support for legacy `.zip / .7z / .tar.gz`.

#### Fixes
- Kept Windows Explorer Preview Pane strictly zero-disk read-only to avoid Low-IL Office popups.
- Fixed COM STA initialization for worker-thread native open and non-admin temp sandbox cleanup on startup.

## [0.1.0] - 2026-12-13

### 中文更新说明

Mizar 首个公开发布版本，主打「高压缩率 + 默认支持免解压全文搜索 + 真正安全的加密 + Windows 预览窗格」。

#### 核心功能
- **三档开放格式（MZAR v1.0）**：
  - `.mzf`（极速）：多核 LZ4，遇到视频/图片等不可压缩文件自动跳过。
  - `.mzb`（均衡）：Zstd + 按文件类型聚类 + FastCDC 跨文件去重。
  - `.mzx`（极限）：16 MiB 固实 LZMA2 + 自动可执行文件 BCJ 预处理 + 去重。
- **默认免解压全文 / 正则搜索**：内置中英文分词倒排索引，不用解压就能直接在内存里搜压缩包里的文本和代码。
- **双模式认证加密与安全防护**：支持「全隐身加密（连文件名和索引一起加密）」与「仅加密内容」两种模式，采用 Argon2id + XChaCha20-Poly1305 + BLAKE3 校验，自带路径穿越（Zip-Slip）与压缩炸弹拦截。
- **增量快照、删除与空间回收**：往压缩包里追加新文件不用重压老数据；删除文件会生成可回溯的历史快照，支持对比任意两个版本差异（`history` / `diff`）以及整理回收空间（`compact`）。
- **兼容常见传统格式**：支持浏览、预览、解压 `.zip`、`.7z`、`.tar`、`.tar.gz`，并能无临时文件流式转成 Mizar 格式。
- **桌面 GUI & Windows 资源管理器预览窗格**：内置桌面客户端，同时提供免管理员注册的 Windows 资源管理器右侧预览窗格（按 `Alt+P` 即可不打开软件直接看目录和搜正文）及右键菜单。

---

### English Release Notes

First public release of **Mizar** — an open-source archive tool built around fast compression, zero-extract full-text search, authenticated encryption, and native Windows Explorer preview.

#### Highlights
- **Three Compression Tiers (`MZAR v1.0`)**: `.mzf` (multi-core LZ4 with smart media skip), `.mzb` (Zstd + file-type clustering + FastCDC dedup), and `.mzx` (solid 16 MiB LZMA2 + x86/PE BCJ filter + dedup).
- **Zero-Extract Full-Text & Regex Search**: Built-in UTF-8 / CJK inverted index for searching archive contents directly in RAM.
- **Authenticated Encryption & Safety Guards**: `FullStealth` (encrypts filenames, index, and data) and `ContentOnly` modes powered by Argon2id + XChaCha20-Poly1305 + keyed BLAKE3, with Zip-Slip and Zip-Bomb protection.
- **Append-Only Snapshots & Compaction**: Append or remove files without recompressing unchanged data, inspect snapshot `history` / `diff`, and reclaim space with `compact`.
- **Legacy Interop, Desktop GUI & Explorer Preview Pane**: Browse, extract, and stream-convert `.zip`, `.7z`, `.tar`, `.tar.gz`, plus desktop GUI and zero-admin Windows Explorer `Alt+P` Preview Pane + right-click menus.
