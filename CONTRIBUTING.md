# 参与贡献指南（Contributing to Mizar）

[English Version (CONTRIBUTING_EN.md)](CONTRIBUTING_EN.md)

欢迎参与 Mizar 开发。本项目采用 **单主干（`main`）+ 平台目录隔离 + PR 协作 + 分平台发版追加** 模式，不维护长期分离的平台分支，确保 Windows、macOS、Linux 三端的核心引擎、安全修复与桌面界面始终保持同步。

- 开放讨论、使用问答与维护者交流：[GitHub Discussions](https://github.com/LukeNcCode/Mizar/discussions)
- Bug 反馈与任务认领：[GitHub Issues](https://github.com/LukeNcCode/Mizar/issues)（重要技术结论与认领记录请统一沉淀在对应 Issue / PR 中）

```text
认领 Issue ─▶ 切短期分支开发 ─▶ 本地测试/真机验证 ─▶ 提交 PR（6 项 CI 全绿）
    ─▶ 审核后 Squash 合入 main ─▶ 管理员推 v* 先发 Windows ─▶ macOS / Linux 手动构建并追加到 Release
```

---

## 一、开发全流程（从认领到发版）

### 第 1 步：筛选与认领 Issue
1. 在 [Issues](https://github.com/LukeNcCode/Mizar/issues) 中按平台标签（`windows` / `macos` / `linux`）、`help wanted` 与当前版本 Milestone（如 `v0.2.4`）筛选待办任务。
2. 准备接手前，在对应 Issue 下留言说明拟实现方案，等待维护者分配（Assign）后再开始编码，避免多人重复开发或方案偏差。
3. 若某个需求同时涉及**公共核心逻辑**与**平台专属适配**（例如既改压缩引擎/共用 UI，又涉及各系统原生右键或窗口特性）：
   - 先由主维护者在 `main` 合入公共核心逻辑与 `PlatformIntegration` trait 接口（自带默认兜底实现，不会破坏其他平台编译）；
   - 再由 macOS / Linux 维护者认领对应的平台适配子任务或子 Issue。

### 第 2 步：拉取最新代码并切出功能分支

一律从最新 `main` 切出**短期功能分支**，命名格式：`<type>/<scope>-<short-desc>`（常用前缀：`feat`、`fix`、`refactor`、`docs`、`chore`），示例：`feat/macos-finder-actions`、`fix/linux-wayland-scale`、`docs/linux-install`。

- **仓库 Collaborator（固定平台维护者）**——直接克隆主仓库：
  ```bash
  git clone https://github.com/LukeNcCode/Mizar.git
  cd Mizar
  git switch main
  git pull origin main
  git switch -c feat/macos-finder-actions
  ```

- **外部社区贡献者**——先 Fork 仓库到个人账号：
  ```bash
  git clone https://github.com/<你的用户名>/Mizar.git
  cd Mizar
  git remote add upstream https://github.com/LukeNcCode/Mizar.git
  git fetch upstream
  git switch -c feat/my-change upstream/main
  ```

### 第 3 步：按模块定位并编写代码

修改前先确认改动落在对应模块内，避免无关文件被带入 PR：

| 任务类型 | 对应模块位置 |
| :--- | :--- |
| MZAR 核心压缩 / 解压 / 快照 / 读取 | `crates/mizar-core/src/{pack,extract,snapshot,archive,types,io_utils}.rs` |
| 传统格式（`.zip` / `.7z` / `.rar` / `.tar.gz`）与格式转换 | `crates/mizar-core/src/legacy/{mod,zip,sevenz,rar,tar,convert,tests}.rs` |
| 格式定义 / 加密 / 分块 / 全文索引 | `crates/mizar-{format,crypto,chunk,index}/` |
| 命令行程序 | `crates/mizar-cli/` |
| GUI 后端状态、DTO 与 IPC 命令 | `crates/mizar-gui/src/{main,state,dto,startup,window_state,i18n_backend}.rs`、`commands/*.rs` |
| GUI 前端界面（零构建原生 ES Modules） | `crates/mizar-gui/ui/js/{state,icons,actions,workspace,modals_pack,modals,main}.js` 与 `ui/locales/*.json` |
| **跨平台系统集成抽象接口** | `crates/mizar-gui/src/platform/mod.rs`（`trait PlatformIntegration`） |
| **Windows 专属** | `crates/mizar-gui/src/platform/windows.rs`、`crates/mizar-preview/`、`installer/` |
| **macOS 专属** | `crates/mizar-gui/src/platform/macos.rs`、`platform/macos/` |
| **Linux 专属** | `crates/mizar-gui/src/platform/linux.rs`、`platform/linux/` |
| 中英双语在线文档 | `docs/`（中文）与 `docs/en/`（英文） |

#### 跨平台接口扩展机制（`PlatformIntegration`）
`crates/mizar-gui/src/platform/mod.rs` 中的 `trait PlatformIntegration` 为所有可选桌面原生能力提供默认兜底实现，`PlatformCapabilities::new(...)` 默认将未适配项置为 `false`：
- **新增平台能力时（通常由主维护者发起）**：在 `PlatformIntegration` 中新增带默认实现的方法，并在 `PlatformCapabilities` 中添加对应字段与 `.with_*()` 构造器，再于 `windows.rs` 覆盖实现；**无需修改 `macos.rs` / `linux.rs`**，三端 CI 自动保持全绿。
- **平台维护者补全适配时**：查阅 `platform/mod.rs` 中的 `trait PlatformIntegration`，仅在 `macos.rs` 或 `linux.rs` 的 `impl PlatformIntegration for Platform` 中覆盖对应方法，并在 `capabilities()` 中链式开启 `.with_*(true)` 即可。

### 第 4 步：本地构建、测试与实机验证

前置环境：Rust stable（1.80+）；修改前端或文档需 Node.js 22+。

#### Windows
```powershell
cargo test --workspace
cargo build --release -p mizar-cli -p mizar-preview -p mizar-gui
```

#### macOS
```bash
# 核心引擎与 CLI 测试
cargo test --workspace --exclude mizar-gui
# 桌面端 GUI 测试与运行
cargo test -p mizar-gui
cargo run -p mizar-gui
# 本地打 Universal .dmg（可选，需提前 rustup target add aarch64-apple-darwin x86_64-apple-darwin）
cd crates/mizar-gui && npx --yes @tauri-apps/cli@2 build --target universal-apple-darwin --bundles dmg
```

#### Linux（Ubuntu / Debian）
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

#### 前端脚本与在线文档校验
```bash
for f in crates/mizar-gui/ui/js/*.js; do node --input-type=module --check < "$f"; done
npm --prefix docs ci && npm --prefix docs run docs:build
```

### 第 5 步：提交 PR、通过 CI 与合入主干
1. 推送功能分支并在 GitHub 发起面向 `main` 的 Pull Request，按 PR 模板如实填写变更说明，正文使用 `Closes #<Issue编号>` 或 `Fixes #<Issue编号>` 自动关联 Issue。
2. 涉及 **macOS 或 Linux 原生能力 / 界面兼容** 的 PR，请在描述中附上 **实机截图或短录屏**（展示核心功能生效以及取消/卸载效果），便于无对应系统的维护者验收。
3. 提交 PR 后 [ci.yml](.github/workflows/ci.yml) 会自动运行全部 **6 项必过检查**（Windows 全量、Linux musl CLI、Linux GUI、macOS CLI、macOS GUI、VitePress 文档），必须全部通过且无新增编译警告。
4. 若并行开发导致与最新 `main` 产生冲突，遵循「先合入者优先，后合入者同步解决冲突」：
   ```bash
   git fetch origin
   git rebase origin/main
   # 解决冲突并复测后推送
   git push --force-with-lease
   ```
   > 仓库启用了「新提交重置旧审批」规则：Approve 后若再次推送提交，需等待重新复核。
5. 审核通过后由主维护者以 **Squash and merge** 合入 `main`；合入后请删除本地与远程功能分支。

### 第 6 步：分平台发版与追加资产（仅维护者操作）
- **Windows 自动发版**：版本号升级、`CHANGELOG.md` 与 `v*` 标签由仓库管理员在 `main` 统一执行；推送 `v*` 后 [release.yml](.github/workflows/release.yml) 自动构建 Windows 安装包与便携包并创建对应 GitHub Release。
- **macOS / Linux 手动构建与追加**：待对应版本 Release 创建后，由 macOS / Linux 维护者在 GitHub Actions 页面手动触发 [release-macos.yml](.github/workflows/release-macos.yml) 或 [release-linux.yml](.github/workflows/release-linux.yml)：
  1. **真机预检**：填写目标 `release_tag`（如 `v0.2.4`）、选择源码来源（`tag` = 按该标签精确源码；`main` = 若平台适配在打标签后才合入主干），保持 `upload_to_release = false` 运行，下载 Actions 产物到真机实测。
  2. **追加发布**：实测无误后再次运行并勾选 `upload_to_release = true`。工作流通过 `gh release upload --clobber` 仅追加/更新本平台资产（`.dmg` / `.deb` / `.AppImage` / `.tar.gz` / `.sha256`），**不会覆盖 Windows 文件或 Release 说明**。若管理员为 `release-append` 环境开启了审批保护，需管理员点击 Approve 后自动上传。

---

## 二、工作目录划分与职责边界

| 角色 / 负责人 | 工作目录 | 职责边界 |
| :--- | :--- | :--- |
| **公共核心与共用界面**<br>（主维护者 `@LukeNcCode` 主导） | `crates/mizar-{format,crypto,chunk,index,core,cli}/`<br>`crates/mizar-gui/ui/`、`crates/mizar-gui/src/{commands/,platform/mod.rs,...}`<br>`Cargo.toml`、`CHANGELOG.md`、`.github/workflows/`、`docs/` | 格式安全、核心压缩引擎、共用界面与 4 语言包、平台抽象接口、版本与流水线维护 |
| **Windows 平台**<br>（主维护者 `@LukeNcCode`） | `crates/mizar-gui/src/platform/windows.rs`<br>`crates/mizar-preview/`、`crates/mizar-{gui,cli}/build.rs`、`installer/` | DWM 标题栏、OLE 拖出解压、预览窗格 DLL、级联右键菜单与安装向导 |
| **macOS 平台**<br>（macOS 维护者） | `crates/mizar-gui/src/platform/macos.rs`、`platform/macos/`<br>协同改动点（需先在 Issue 确认）：`tauri.conf.json`（`bundle.macOS` / `fileAssociations`）、`main.rs` 中 `RunEvent::Opened` | Finder 快速操作、AppKit 拖出、macOS 外观适配、`.dmg` / Homebrew 分发 |
| **Linux 平台**<br>（Linux 维护者） | `crates/mizar-gui/src/platform/linux.rs`、`platform/linux/`<br>协同改动点（需先在 Issue 确认）：`tauri.conf.json`（`bundle.linux`） | Dolphin / Nautilus / Thunar 右键集成、X11 / Wayland 适配、`.deb` / `.AppImage` / AUR / Flatpak |

---

## 三、代码质量、安全与多语言规范

- **单一职责与零越界**：一个 PR 只解决一个明确需求或 Bug；平台 PR 请收敛在对应工作目录内。修改核心 crate、CI 工作流或在 `Cargo.toml` 新增依赖前，**请先在 Issue 中沟通确认**。
- **不改版本号、不提交产物**：各平台 PR 无需修改版本号；禁止提交 `target/`、`dist/` 或大体积测试二进制文件。
- **安全底线**：
  - 禁止引入未经审核的外部网络请求或拼接 Shell 命令字符串；调用外部程序须防范短横线参数注入并回收子进程；
  - 所有解压与临时文件路径必须经过 `normalize_archive_path` / `safe_join_extract_path` 校验，维持 Zip-Bomb 防护上限；Unix 临时目录权限须保持 `0o700`。
- **四语言同步**：修改前端或后端可见文案时，须同步更新 `crates/mizar-gui/ui/locales/{en,zh-CN,zh-TW,ja}.json`（`cargo test -p mizar-gui` 会自动校验键名与 `{占位符}` 一致性），措辞保持准确、克制。

---

## 四、macOS / Linux 维护者优先认领方向

- **macOS**（`crates/mizar-gui/src/platform/macos.rs` + `platform/macos/`）：
  - 实现 `PlatformIntegration::toggle_shell_integration` / `is_shell_integration_enabled`，支持一键安装与卸载 Finder 快速操作（`~/Library/Services/*.workflow`，无需付费 Apple 开发者证书）；
  - 实机验证 `.dmg` 安装、深浅色外观、Retina 窗口尺寸记忆以及 Finder 双击/拖放打开；
  - 维护 Homebrew Cask 配方，或探索 AppKit 原生拖出解压（`start_native_file_drag`）与 QuickLook 预览。
- **Linux**（`crates/mizar-gui/src/platform/linux.rs` + `platform/linux/`）：
  - 实现 `PlatformIntegration::toggle_shell_integration` / `is_shell_integration_enabled`，支持 Nautilus / KDE Dolphin / Thunar 用户级右键菜单集成；
  - 实机验证 `.deb` / `.AppImage` 在 X11 与 Wayland 下的缩放、主题、原生文件对话框及中文输入法表现；
  - 补充 AUR（Arch）/ Flatpak / `.rpm` 分发支持。
