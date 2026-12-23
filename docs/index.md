# Mizar 使用文档

Mizar 是面向桌面与命令行的压缩包工具，支持原生 `.mzf / .mzb / .mzx` 格式，以及 `.zip / .7z / .rar / .tar / .tar.gz / .tar.xz / .tar.zst` 与常见容器格式（`.apk / .jar / .epub` 等）。

## 目录索引

| 章节 | 内容概览 |
| :--- | :--- |
| [快速上手](/guide/getting-started) | 安装程序与便携版、三档格式、智能解压、预览元数据列、设置中心与自定义右键菜单 |
| [远程压缩包与鉴权](/guide/remote) | HTTP Range 按需直读、[Basic / WebDAV 与 Bearer Token 说明](/guide/remote#auth)、代理与 `mizar serve` |
| [搜索、挂载与分卷](/guide/search-and-mount) | 免解压全文与正则检索、PDF/Office 检索、Windows 虚拟盘挂载、分卷直读与历史快照 |
| [加密与安全防护](/guide/security) | Mizar 三种加密与多钥匙、`.zip / .7z` 加密压缩、本地密码记忆与压缩炸弹防护 |
| [AI 与 Agent 集成 (MCP)](/guide/ai-and-mcp) | Agent 友好型 CLI（`--json` / `--lines`）、内置 `SKILL.md` 与常驻 `mizar mcp` 服务 |
| [命令行参考](/reference/cli) | `mizar` CLI 全部子命令、JSON 输出、MCP 服务、远程鉴权参数与环境变量 |

## 常用问题直达

- **远程弹窗里的 `Bearer Token` 填什么？** → 见 [身份验证说明](/guide/remote#auth)。仅私有接口或令牌鉴权服务需要填写，公开直链选「无」，网盘/NAS 账号密码选「Basic / WebDAV」。
- **`.mzf`、`.mzb`、`.mzx` 选哪个？** → 日常默认选 `.mzb`；追求最快速度选 `.mzf`；追求最小体积选 `.mzx`。详见 [三档对比](/guide/getting-started#三档压缩格式怎么选)。
- **加密 `.zip` 的「兼容模式」和「AES-256」怎么选？** → 需要发给别人直接用 Windows 11/10 资源管理器解压选默认「兼容模式（ZipCrypto）」；追求高强度加密且接收方使用 Mizar / 7-Zip / WinRAR / Bandizip 选「高强度（AES-256）」。详见 [传统格式加密压缩与格式转换](/guide/security#传统格式加密压缩与格式转换)。
- **智能解压怎么判断建不建文件夹？** → 压缩包顶层只有 1 个文件或 1 个目录时直接解压，顶层有 2 项及以上时自动创建同名文件夹。详见 [智能解压](/guide/getting-started#智能解压)。
- **右键菜单解压完窗口为什么自动关闭了？** → 右键快捷操作完成后默认自动关闭窗口，从软件主界面发起的解压不会自动关闭。详见 [Windows 系统集成](/guide/getting-started#windows-系统集成)。
- **怎么让 AI / Coding Agent 直接检索压缩包？** → 带终端的 Agent 直接使用 `--json` / `--lines` 与内置 `SKILL.md`，桌面 AI 客户端或高频查加密/远程包推荐使用 `mizar mcp`（支持 MultiScope 子钥匙最小权限隔离）。详见 [AI 与 Agent 集成](/guide/ai-and-mcp)。
- **合法的高压缩率文件被当成压缩炸弹拦截怎么办？** → 使用命令行 `mizar extract <文件> -d <目录> --allow-high-ratio`。详见 [放行合法的高压缩率文件](/guide/security#放行合法的高压缩率文件)。
