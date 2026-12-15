# Contributing to Mizar / 参与贡献指南

欢迎参与 Mizar 开发！本项目采用 **单主干（`main`）+ 平台工作目录隔离 + PR 协作** 模式，不维护长期分离的平台分支，确保 Windows、macOS、Linux 三端的核心引擎、安全修复与桌面界面始终同步。

---

## 一、明确的工作目录划分

为了减少并行开发时的代码冲突并清晰界定审核责任，仓库按以下边界划分工作目录：

### 1. 公共核心与通用界面（主维护者 `@LukeNcCode` 统一主导）
| 目录 / 文件 | 职责说明 |
| :--- | :--- |
| `crates/mizar-format/`、`mizar-crypto/`、`mizar-chunk/`、`mizar-index/`、`mizar-core/` | `MZAR v1.1` 格式、加密安全、压缩引擎、全文检索、传统格式读写与流式转换 |
| `crates/mizar-cli/` | 跨平台 `mizar` 命令行程序 |
| `crates/mizar-gui/ui/` | Tauri 2 三端共用前端界面与 4 语言包（纯静态资源，零构建工具） |
| `crates/mizar-gui/src/main.rs`、`window_state.rs`、`i18n_backend.rs`、`platform/mod.rs` | GUI 通用 IPC 命令、窗口记忆、后端多语言与平台抽象接口 |
| `Cargo.toml`、`CHANGELOG.md`、`.github/workflows/` | 工作区依赖、版本号、更新日志与 CI/Release 流水线 |
| `docs/` | VitePress 中英双语在线文档 |

### 2. Windows 平台工作目录（主维护者 `@LukeNcCode` 负责）
| 目录 / 文件 | 职责说明 |
| :--- | :--- |
| `crates/mizar-gui/src/platform/windows.rs` | DWM 标题栏配色、OLE 拖出解压、`ShellExecuteW`、MOTW、HKCU 系统集成开关 |
| `crates/mizar-preview/` | Windows 资源管理器预览窗格 DLL（`mizar_preview.dll`）与级联右键菜单/文件图标注册 |
| `crates/mizar-gui/build.rs`、`crates/mizar-cli/build.rs` | Windows PE 图标、清单（Manifest）与版本信息嵌入 |
| `installer/` | Inno Setup 6 双语安装脚本与简体中文语言包 |

### 3. macOS 平台工作目录（macOS 维护者负责）
| 目录 / 文件 | 职责说明 |
| :--- | :--- |
| `crates/mizar-gui/src/platform/macos.rs` | macOS 原生集成代码（配置目录、`open` 外部打开、Finder 快速操作、AppKit 拖出等） |
| `platform/macos/` | macOS 专属打包与集成资源（Finder `.workflow` 模板、Homebrew Cask / QuickLook 脚本等） |
| 协同改动点（改动需提前说明） | `crates/mizar-gui/tauri.conf.json`（`bundle.macOS` / `fileAssociations`）、`main.rs` 中 `RunEvent::Opened` |

### 4. Linux 平台工作目录（Linux 维护者负责）
| 目录 / 文件 | 职责说明 |
| :--- | :--- |
| `crates/mizar-gui/src/platform/linux.rs` | Linux 原生集成代码（XDG 配置目录、`xdg-open`、文件管理器右键集成、GTK/Wayland 适配等） |
| `platform/linux/` | Linux 专属桌面与分发资源（Dolphin ServiceMenu / Nautilus 脚本、AUR `PKGBUILD` / Flatpak / `.rpm` 等） |
| 协同改动点（改动需提前说明） | `crates/mizar-gui/tauri.conf.json`（`bundle.linux`） |

> **跨平台接口协作约定**：当主维护者开发涉及系统原生能力的新功能并在 `platform/mod.rs` 新增接口时，会在 `windows.rs` 中实现并在 `macos.rs` / `linux.rs` 留好可编译占位，随后开启带 `help wanted` 标签的 Issue，由 macOS / Linux 维护者在各自工作目录中补全实现。

---

## 二、PR 提交与验收规范

### 1. 分支与标题规范
- 一律从最新 `main` 切出**短期功能分支**，命名格式：`<type>/<scope>-<short-desc>`，合入后删除分支：
  - 示例：`feat/macos-finder-actions`、`fix/linux-wayland-scale`、`feat/smart-extract`、`docs/macos-guide`
- 常用前缀：`feat`（新功能）、`fix`（修复）、`refactor`（重构）、`docs`（文档）、`chore`（构建/杂项）。
- PR 标题简明概括变更内容；正文使用 `Closes #<Issue编号>` 或 `Fixes #<Issue编号>` 自动关联并关闭对应 Issue。

### 2. 改动边界与粒度
- **单一职责**：一个 PR 只解决一个明确需求或 Bug，避免混入无关的格式调整或大范围代码重构。
- **不越界修改**：平台专属 PR 应尽量收敛在对应平台工作目录内；如需修改核心 crate（`mizar-core` / `mizar-crypto` 等）、`.github/workflows/` 或在 `Cargo.toml` 新增第三方依赖，**请先在对应 Issue 中说明并确认**。
- **保持三端可编译**：修改 `platform/mod.rs` 公共签名时，必须同步更新 `windows.rs`、`macos.rs`、`linux.rs`，不得破坏其他平台构建。

### 3. 质量、安全与多语言要求
- **CI 全绿且零新增警告**：提交前请运行本地测试，并确保 PR 的 6 项 GitHub Actions 检查全部通过。
- **安全底线**：
  - 禁止引入未经审核的外部网络请求或拼接 Shell 命令字符串（外部命令参数须防短横线选项注入并妥善回收子进程）；
  - 解压与临时路径必须经过 `normalize_archive_path` / `safe_join_extract_path` 校验，维持 Zip-Bomb 体积限制，Unix 临时目录权限须保持 `0o700`。
- **四语言同步**：若改动了前端或后端提示文案，必须同步更新 `crates/mizar-gui/ui/locales/{en,zh-CN,zh-TW,ja}.json`（`cargo test -p mizar-gui` 会自动校验键名与 `{占位符}` 一致性），文案保持克制准确。
- **无无关文件**：不得提交编译产物、`dist/` 或大体积测试二进制文件。

### 4. 实机验证与审核合并流程
- **异平台验货**：涉及 **macOS 或 Linux 原生能力/界面兼容** 的 PR，请在 PR 描述中附上 **实机截图或短录屏**（展示核心操作成功及取消/卸载效果），便于无对应设备的维护者验收。
- **冲突处理**：并行开发遵循「先合入者优先，后合入者负责拉取最新 `main` 解决冲突」。
- **合入方式**：审核通过后由主维护者以 **Squash and merge** 合入 `main` 并清理分支；若 Approve 后又追加了新提交，既有审批会自动失效，需重新复核。
- **发版权限**：版本号变更与 `v*` 标签发布由仓库管理员在 `main` 统一执行，各平台 PR 无需自行修改版本号。

---

## 三、本地构建与测试

前置依赖：Rust stable 工具链（1.80+）；修改文档需 Node.js 22+。

### Windows
```powershell
cargo test --workspace
cargo build --release -p mizar-cli -p mizar-preview -p mizar-gui
```

### macOS
```bash
# 核心 + CLI 测试
cargo test --workspace --exclude mizar-gui
# 桌面端 GUI 测试与运行
cargo test -p mizar-gui
cargo run -p mizar-gui
# 打包 Universal .dmg（需先执行 rustup target add aarch64-apple-darwin x86_64-apple-darwin）
cd crates/mizar-gui && npx --yes @tauri-apps/cli@2 build --target universal-apple-darwin --bundles dmg
```

### Linux (Ubuntu / Debian)
```bash
# 安装 GTK / WebKit2GTK 依赖
sudo apt-get update && sudo apt-get install -y \
  libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev patchelf

# 运行测试与桌面端
cargo test --workspace
cargo run -p mizar-gui

# 静态 musl CLI 构建（可选）
sudo apt-get install -y musl-tools
rustup target add x86_64-unknown-linux-musl
CC_x86_64_unknown_linux_musl=musl-gcc \
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static" \
  cargo build --release --target x86_64-unknown-linux-musl -p mizar-cli
```

### 文档与前端校验
```bash
node --check crates/mizar-gui/ui/app.js
npm --prefix docs ci && npm --prefix docs run docs:build
```

---

## 四、macOS / Linux 维护者欢迎认领方向

- **macOS**（`crates/mizar-gui/src/platform/macos.rs` + `platform/macos/`）：
  - 在「系统集成」开关中支持安装/卸载 Finder 快速操作（`~/Library/Services/*.workflow`），无需付费 Apple 开发者证书即可提供右键压缩/解压/转换；
  - 实机测试 `.dmg` 安装、深浅色外观、Retina 窗口尺寸记忆与 Finder 双击/拖放打开；
  - 维护 Homebrew Cask 公式，或探索 QuickLook 预览插件与 AppKit 拖出解压。
- **Linux**（`crates/mizar-gui/src/platform/linux.rs` + `platform/linux/`）：
  - 为 Nautilus / KDE Dolphin / Thunar 提供用户级右键菜单集成开关；
  - 实机验证 `.deb` / `.AppImage` 在 X11 与 Wayland 下的主题、缩放、文件对话框及中文输入法表现；
  - 补充 AUR（Arch）/ Flatpak / `.rpm` 分发支持。

---

## Quick English Summary

- **Single `main` trunk** (no long-lived OS branches): branch from `main` as `<type>/<scope>-<desc>`, open a focused PR with `Closes #<id>`, and merge via **Squash and merge** after all 6 CI checks pass.
- **Directory ownership**:
  - Core & shared UI: `crates/mizar-{format,crypto,chunk,index,core,cli}/`, `crates/mizar-gui/ui/`
  - Windows: `crates/mizar-gui/src/platform/windows.rs`, `crates/mizar-preview/`, `installer/`
  - macOS: `crates/mizar-gui/src/platform/macos.rs`, `platform/macos/`
  - Linux: `crates/mizar-gui/src/platform/linux.rs`, `platform/linux/`
- **Rules**: keep changes scoped to your platform directory, discuss new dependencies or core edits in an Issue first, keep all 4 locales in sync, and attach screenshots/recordings for macOS or Linux native features.
