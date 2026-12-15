## 变更说明 / Summary

<!-- 简述本次修改解决的问题或新增的能力 -->
- 

## 关联 Issue / Linked Issue

<!-- 合并后自动关闭对应 Issue，例如 Closes #12 -->
Closes #

## 目标平台与修改范围 / Platform & Scope

- [ ] 全平台通用 / Cross-platform（核心引擎 / 共用 UI）
- [ ] Windows（`platform/windows.rs` / `mizar-preview` / `installer`）
- [ ] macOS（`platform/macos.rs` / `platform/macos/`）
- [ ] Linux（`platform/linux.rs` / `platform/linux/`）
- [ ] 文档 / Docs（`docs/` / `README`）

## 实机验证 / Verification (macOS & Linux PR 必填截图或录屏说明)

<!-- 请说明测试的系统版本、桌面环境与验证结果；涉及原生界面或右键集成请贴图/录屏 -->
- 测试环境：
- 验证结果：

## 自测清单 / Checklist

- [ ] 仅包含与本 PR 主题直接相关的改动，未引入无关依赖或编译产物
- [ ] `cargo test` 通过且无新增编译警告（全部 6 项 CI 需通过）
- [ ] 若改动 `platform/mod.rs` 的 `PlatformIntegration` 接口，新增方法已提供默认实现（或已同步更新受影响平台）
- [ ] 若修改前端脚本或提示文案，已通过 `crates/mizar-gui/ui/js/*.js` 的 Node ESM 语法检查且同步 4 语言包
- [ ] 若修改文档，已通过 `npm --prefix docs run docs:build`
- [ ] 未改动版本号（发版版本号由主维护者统一维护）
