# Linux Platform Resources / Linux 平台专属资源

This directory stores **Linux-specific desktop integration and distribution packaging assets**, paired with `crates/mizar-gui/src/platform/linux.rs`.  
本目录用于存放 **Linux 专属的桌面集成与发行版打包资源**，与 Rust 原生代码 `crates/mizar-gui/src/platform/linux.rs` 配合维护。

## Recommended Contents / 适合放置的内容
- File manager context menu templates (KDE Dolphin `ServiceMenus`, GNOME Nautilus scripts, Thunar custom actions) / 文件管理器右键菜单模板
- Distribution packaging manifests (Arch AUR `PKGBUILD`, Flatpak manifest, `.rpm` spec) / 发行版打包配置
- X11 / Wayland compatibility notes and desktop-environment test helpers / X11 / Wayland 兼容性说明与测试辅助脚本

Before opening a PR, please read [CONTRIBUTING.md](../../CONTRIBUTING.md) / [CONTRIBUTING_EN.md](../../CONTRIBUTING_EN.md).
