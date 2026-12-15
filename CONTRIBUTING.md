# Contributing to Mizar / 参与贡献指南

欢迎参与 Mizar 开发！本项目采用 **单主干（`main`）+ 平台模块隔离 + PR 协作** 模式，不维护长期分离的系统分支，确保 Windows、macOS、Linux 三端的核心压缩引擎、安全修复与界面功能始终同步发布。

---

## 一、目录与平台分工

| 路径 | 职责 | 适用平台 |
| :--- | :--- | :--- |
| `crates/mizar-format` / `mizar-crypto` / `mizar-chunk` / `mizar-index` / `mizar-core` | 核心格式、加密、压缩、检索、传统格式读写与流式转换 | 全平台共用 |
| `crates/mizar-cli` | `mizar` 命令行工具 | 全平台共用 |
| `crates/mizar-gui/ui/` | Tauri 2 前端界面与 4 语言包（零构建工具纯静态资源） | 全平台共用 |
| `crates/mizar-gui/src/window_state.rs` | 窗口尺寸/位置/主题持久化与布局逻辑 | 全平台共用 |
| `crates/mizar-gui/src/platform/windows.rs` + `crates/mizar-preview/` + `installer/` | Windows DWM 标题栏、OLE 拖出解压、资源管理器预览窗格、右键菜单与 Inno Setup 安装向导 | Windows |
| `crates/mizar-gui/src/platform/macos.rs` | macOS 原生集成入口（Finder 快速操作、拖出解压、系统配置目录等） | macOS |
| `crates/mizar-gui/src/platform/linux.rs` | Linux 原生集成入口（文件管理器右键菜单、XDG 配置目录、Wayland/GTK 适配等） | Linux |
| `docs/` | VitePress 中英双语文档 | 文档 |

> 平台维护者无需修改核心压缩与加密逻辑，绝大多数原生体验改进只需改动 `crates/mizar-gui/src/platform/<os>.rs` 以及对应打包配置。

---

## 二、本地构建与测试

前置依赖：Rust stable 工具链（1.80+）；修改文档需 Node.js 20+。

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
# 打包 Universal .dmg（需安装 rustup target add aarch64-apple-darwin x86_64-apple-darwin）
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

## 三、macOS / Linux 平台维护者欢迎认领方向

如果你常用 macOS 或 Linux，欢迎通过 Issue / PR 认领以下任意方向：

- **macOS**（`crates/mizar-gui/src/platform/macos.rs`）：
  - 在「系统集成」开关中支持安装/卸载 Finder 快速操作（`~/Library/Services/*.workflow`），无需付费 Apple 开发者证书即可提供右键压缩/解压/转换；
  - 实机测试 `.dmg` 安装、深浅色外观、Retina 窗口尺寸记忆与 Finder 双击/拖放打开；
  - 维护 Homebrew Cask 公式或探索 QuickLook 预览插件、AppKit 拖出解压。
- **Linux**（`crates/mizar-gui/src/platform/linux.rs`）：
  - 为 Nautilus / KDE Dolphin / Thunar 提供右键菜单集成开关；
  - 实机验证 `.deb` / `.AppImage` 在 X11 与 Wayland 下的主题、缩放、文件对话框及中文输入法表现；
  - 补充 AUR（Arch）/ Flatpak / `.rpm` 分发支持。

---

## 四、PR 提交规范

1. 从 `main` 切出短期功能分支（例如 `feat/macos-quick-actions` 或 `fix/linux-wayland-theme`），合入后删除分支；
2. 提交前运行 `cargo test` 并确认零新增编译警告；若修改了前端文案，确保 `ui/locales/{en,zh-CN,zh-TW,ja}.json` 键名与 `{占位符}` 一致（`cargo test -p mizar-gui` 会自动校验）；
3. 涉及压缩包解压或外部路径的代码，必须保持 Zip-Slip 路径校验、Zip-Bomb 体积限制与 Unix 临时目录 `0o700` 权限约束；
4. 所有变更统一走 PR 并通过 GitHub Actions 全平台 CI 检查后合入 `main`。

---

## Quick English Summary

- Mizar uses a **single `main` trunk** for Windows, macOS, and Linux (no long-lived per-OS branches).
- OS-specific GUI integration is isolated under `crates/mizar-gui/src/platform/{windows,macos,linux}.rs`.
- Open a short-lived feature branch / fork PR against `main`, ensure `cargo test` passes with zero warnings, and verify on your target OS. Co-maintainers for **macOS** and **Linux** are welcome!
