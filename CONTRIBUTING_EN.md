# Contributing to Mizar

[简体中文 (CONTRIBUTING.md)](CONTRIBUTING.md)

Thank you for your interest in contributing to Mizar. This repository uses a **single `main` trunk + platform directory isolation + Pull Request review + staggered per-platform release appends** workflow. We do not keep long-lived OS branches, ensuring the core engine, security fixes, and shared desktop UI stay aligned across Windows, macOS, and Linux.

- Open discussions, Q&A, and maintainer coordination: [GitHub Discussions](https://github.com/LukeNcCode/Mizar/discussions)
- Bug reports and tracked tasks: [GitHub Issues](https://github.com/LukeNcCode/Mizar/issues) (keep final design decisions and task assignments recorded in the corresponding Issue or PR)

```text
Claim Issue ─▶ Short-lived Branch ─▶ Local Test & Real-OS Check ─▶ Open PR (6 CI Checks)
    ─▶ Review & Squash Merge to main ─▶ Admin tags v* (Windows Release) ─▶ macOS / Linux Append Assets
```

---

## 1. End-to-End Development Workflow

### Step 1: Find and Claim an Issue
1. Browse [Issues](https://github.com/LukeNcCode/Mizar/issues) filtered by platform label (`windows`, `macos`, `linux`), `help wanted`, and the active release Milestone (e.g. `v0.2.4`).
2. Leave a brief comment outlining your plan before coding and wait to be assigned by the maintainer so work is not duplicated and the approach is aligned upfront.
3. For features spanning both **cross-platform core/UI** and **OS-specific integration**:
   - The lead maintainer lands the shared core logic and `PlatformIntegration` trait method (with a safe default fallback so other platforms keep compiling) on `main` first.
   - macOS and Linux maintainers then claim the corresponding platform adaptation task or follow-up Issue.

### Step 2: Sync `main` and Create a Feature Branch

Always branch from the latest `main` using `<type>/<scope>-<short-desc>` (prefixes: `feat`, `fix`, `refactor`, `docs`, `chore`), e.g. `feat/macos-finder-actions`, `fix/linux-wayland-scale`, or `docs/linux-install`.

- **Repository Collaborators (Platform Co-Maintainers)** — clone directly:
  ```bash
  git clone https://github.com/LukeNcCode/Mizar.git
  cd Mizar
  git switch main
  git pull origin main
  git switch -c feat/macos-finder-actions
  ```

- **External Contributors** — fork first and track `upstream`:
  ```bash
  git clone https://github.com/<your-username>/Mizar.git
  cd Mizar
  git remote add upstream https://github.com/LukeNcCode/Mizar.git
  git fetch upstream
  git switch -c feat/my-change upstream/main
  ```

### Step 3: Navigate the Codebase and Implement

Keep changes focused on the relevant modules:

| Area | Path |
| :--- | :--- |
| MZAR core pack, extract, snapshots, reader | `crates/mizar-core/src/{pack,extract,snapshot,archive,types,io_utils}.rs` |
| Legacy formats (`.zip`, `.7z`, `.rar`, `.tar.gz`) & conversion | `crates/mizar-core/src/legacy/{mod,zip,sevenz,rar,tar,convert,tests}.rs` |
| Binary format, cryptography, chunking, full-text index | `crates/mizar-{format,crypto,chunk,index}/` |
| Cross-platform CLI | `crates/mizar-cli/` |
| GUI backend state, DTOs, and IPC commands | `crates/mizar-gui/src/{main,state,dto,startup,window_state,i18n_backend}.rs`, `commands/*.rs` |
| GUI frontend (zero-bundler native ES Modules) | `crates/mizar-gui/ui/js/{state,icons,actions,workspace,modals_pack,modals,main}.js`, `ui/locales/*.json` |
| **Cross-platform OS integration contract** | `crates/mizar-gui/src/platform/mod.rs` (`trait PlatformIntegration`) |
| **Windows-specific** | `crates/mizar-gui/src/platform/windows.rs`, `crates/mizar-preview/`, `installer/` |
| **macOS-specific** | `crates/mizar-gui/src/platform/macos.rs`, `platform/macos/` |
| **Linux-specific** | `crates/mizar-gui/src/platform/linux.rs`, `platform/linux/` |
| Bilingual VitePress documentation | `docs/` (Chinese) and `docs/en/` (English) |

#### How Cross-Platform Extension Points Work (`PlatformIntegration`)
`trait PlatformIntegration` in `crates/mizar-gui/src/platform/mod.rs` provides safe default fallbacks for every optional OS capability, and `PlatformCapabilities::new(...)` defaults unimplemented feature flags to `false`:
- **Adding a new OS capability**: add a trait method with a default implementation plus a capability field/builder (`.with_*()`) in `platform/mod.rs`, then override it on Windows. **`macos.rs` and `linux.rs` do not need boilerplate stubs** and all 6 CI jobs stay green.
- **Implementing a capability on macOS or Linux**: override the method inside `impl PlatformIntegration for Platform` in `macos.rs` or `linux.rs`, and enable the corresponding `.with_*(true)` flag in `capabilities()`.

### Step 4: Build, Test, and Verify Locally

Prerequisites: Rust stable (1.80+); Node.js 22+ when editing frontend scripts or docs.

#### Windows
```powershell
cargo test --workspace
cargo build --release -p mizar-cli -p mizar-preview -p mizar-gui
```

#### macOS
```bash
# Core + CLI tests
cargo test --workspace --exclude mizar-gui
# Desktop GUI tests and local launch
cargo test -p mizar-gui
cargo run -p mizar-gui
# Optional Universal .dmg bundle (requires `rustup target add aarch64-apple-darwin x86_64-apple-darwin`)
cd crates/mizar-gui && npx --yes @tauri-apps/cli@2 build --target universal-apple-darwin --bundles dmg
```

#### Linux (Ubuntu / Debian)
```bash
# Install GTK / WebKit2GTK dependencies
sudo apt-get update && sudo apt-get install -y \
  libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev patchelf

# Run full tests and desktop GUI
cargo test --workspace
cargo run -p mizar-gui

# Optional static musl CLI build
sudo apt-get install -y musl-tools
rustup target add x86_64-unknown-linux-musl
CC_x86_64_unknown_linux_musl=musl-gcc \
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static" \
  cargo build --release --target x86_64-unknown-linux-musl -p mizar-cli
```

#### Frontend ES Modules & Documentation Checks
```bash
for f in crates/mizar-gui/ui/js/*.js; do node --input-type=module --check < "$f"; done
npm --prefix docs ci && npm --prefix docs run docs:build
```

### Step 5: Open a Pull Request, Pass CI, and Merge
1. Push your branch and open a Pull Request against `main`. Fill out the PR template and link the Issue with `Closes #<id>` or `Fixes #<id>`.
2. For **macOS or Linux native integration / UI compatibility** PRs, attach **real-machine screenshots or a short screen recording** demonstrating both the enabled flow and cancel/uninstall behavior so maintainers without that OS can verify it confidently.
3. All **6 required CI checks** in [ci.yml](.github/workflows/ci.yml) (Windows full workspace, Linux musl CLI, Linux GUI, macOS CLI, macOS GUI, VitePress docs) must pass with zero new compiler warnings.
4. If concurrent PRs create merge conflicts, the later PR rebases onto the latest `main`:
   ```bash
   git fetch origin
   git rebase origin/main
   # resolve conflicts, re-run tests, then update your branch
   git push --force-with-lease
   ```
   > Pushing new commits after approval dismisses stale approvals and requires re-review.
5. Once approved and green, the lead maintainer merges via **Squash and merge**. Delete your feature branch after merge.

### Step 6: Staggered Per-Platform Releases (Maintainers Only)
- **Windows Release (automatic)**: Version bumps, `CHANGELOG.md`, and `v*` tags are cut on `main` by the repository admin. Pushing a `v*` tag triggers [release.yml](.github/workflows/release.yml), which builds Windows artifacts (`Setup.exe`, portable `.zip`, `.sha256`) and publishes the GitHub Release first.
- **macOS & Linux Releases (manual append)**: After the Release exists, the macOS or Linux maintainer runs [release-macos.yml](.github/workflows/release-macos.yml) or [release-linux.yml](.github/workflows/release-linux.yml) via **Actions -> Run workflow**:
  1. **Dry-run verification**: Enter `release_tag` (e.g. `v0.2.4`), choose `source_ref` (`tag` for exact tag source, or `main` if follow-up platform fixes merged after tagging), leave `upload_to_release = false`, and download the resulting Actions artifact for real-machine smoke testing.
  2. **Append to Release**: Re-run with `upload_to_release = true`. The workflow runs `gh release upload --clobber` to attach/replace only that platform's binaries (`.dmg` / `.deb` / `.AppImage` / `.tar.gz` / `.sha256`) without touching Windows assets or release notes. If the `release-append` Environment has required reviewers enabled, the admin clicks **Approve** before upload executes.

---

## 2. Directory Boundaries & Ownership

| Role / Owner | Directories & Files | Scope |
| :--- | :--- | :--- |
| **Core & Shared UI**<br>(Lead maintainer `@LukeNcCode`) | `crates/mizar-{format,crypto,chunk,index,core,cli}/`<br>`crates/mizar-gui/ui/`, `crates/mizar-gui/src/{commands/,platform/mod.rs,...}`<br>`Cargo.toml`, `CHANGELOG.md`, `.github/workflows/`, `docs/` | Format & security invariants, compression engine, shared UI & 4 locales, platform trait contract, releases & CI |
| **Windows**<br>(Lead maintainer `@LukeNcCode`) | `crates/mizar-gui/src/platform/windows.rs`<br>`crates/mizar-preview/`, `crates/mizar-{gui,cli}/build.rs`, `installer/` | DWM titlebar theme, OLE drag-out, Explorer Preview Pane DLL, shell menus & Inno Setup installer |
| **macOS**<br>(macOS maintainer) | `crates/mizar-gui/src/platform/macos.rs`, `platform/macos/`<br>Shared touchpoints (discuss in Issue first): `tauri.conf.json` (`bundle.macOS` / `fileAssociations`), `RunEvent::Opened` in `main.rs` | Finder Quick Actions, AppKit drag-out, native appearance tweaks, `.dmg` / Homebrew distribution |
| **Linux**<br>(Linux maintainer) | `crates/mizar-gui/src/platform/linux.rs`, `platform/linux/`<br>Shared touchpoints (discuss in Issue first): `tauri.conf.json` (`bundle.linux`) | Dolphin / Nautilus / Thunar menus, X11 / Wayland polish, `.deb` / `.AppImage` / AUR / Flatpak |

---

## 3. Quality, Security, and Localization Standards

- **Focused PRs & clear boundaries**: Solve one Issue or bug per PR and keep platform PRs within your platform directory. Discuss changes to core crates, CI workflows, or new `Cargo.toml` dependencies in an Issue before implementing.
- **No version bumps or build outputs**: Do not modify version numbers in feature PRs, and never commit `target/`, `dist/`, or large test binaries.
- **Security invariants**:
  - Never introduce unreviewed outbound network requests or shell-interpolated command strings; guard external launcher arguments against leading `-` option injection and reap child processes.
  - Route all extraction and temporary paths through `normalize_archive_path` / `safe_join_extract_path`, preserve Zip-Bomb bounds, and keep Unix temporary directories at mode `0o700`.
- **4-locale parity**: Any user-visible string change must update all four files under `crates/mizar-gui/ui/locales/{en,zh-CN,zh-TW,ja}.json` (`cargo test -p mizar-gui` enforces key and `{placeholder}` parity). Keep copy clear, direct, and restrained.

---

## 4. Priority Areas for macOS & Linux Maintainers

- **macOS** (`crates/mizar-gui/src/platform/macos.rs` + `platform/macos/`):
  - Implement `PlatformIntegration::toggle_shell_integration` / `is_shell_integration_enabled` to install/uninstall Finder Quick Actions (`~/Library/Services/*.workflow`, no paid Apple Developer certificate required).
  - Verify `.dmg` installation, light/dark appearance, Retina window state persistence, and Finder double-click / drag-to-open behavior on real hardware.
  - Maintain a Homebrew Cask formula, or explore AppKit native drag-out (`start_native_file_drag`) and QuickLook integration.
- **Linux** (`crates/mizar-gui/src/platform/linux.rs` + `platform/linux/`):
  - Implement `PlatformIntegration::toggle_shell_integration` / `is_shell_integration_enabled` for Nautilus, KDE Dolphin, or Thunar user-level context menus.
  - Verify `.deb` / `.AppImage` scaling, theming, native file dialogs, and CJK IME behavior across X11 and Wayland.
  - Add AUR (Arch), Flatpak, or `.rpm` packaging support.
