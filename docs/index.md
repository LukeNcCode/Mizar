# Mizar 使用文档

Mizar 是面向桌面与命令行的压缩包工具，支持原生 `.mzf / .mzb / .mzx` 格式以及 `.zip / .7z / .rar / .tar / .tar.gz`。

## 目录索引

| 章节 | 内容概览 |
| :--- | :--- |
| [快速上手](/guide/getting-started) | 安装程序与便携版、`.mzf / .mzb / .mzx` 三档选择、Windows 右键菜单与预览窗格 |
| [远程压缩包与鉴权](/guide/remote) | HTTP Range 按需直读、[Basic / WebDAV 与 Bearer Token 说明](/guide/remote#auth)、代理与 `mizar serve` |
| [搜索、挂载与分卷](/guide/search-and-mount) | 免解压全文与正则检索、PDF/Office 检索、Windows 虚拟盘挂载、分卷直读与历史快照 |
| [加密与安全防护](/guide/security) | 隐身加密、多钥匙分权限与钥匙环管理、压缩炸弹 / 重叠条目 / 非法格式拦截 |
| [命令行参考](/reference/cli) | `mizar` CLI 全部子命令、远程鉴权参数与环境变量 |

## 常用问题直达

- **远程弹窗里的 `Bearer Token` 填什么？** → 见 [身份验证说明](/guide/remote#auth)。仅私有接口或令牌鉴权服务需要填写，公开直链选「无」，网盘/NAS 账号密码选「Basic / WebDAV」。
- **`.mzf`、`.mzb`、`.mzx` 选哪个？** → 日常默认选 `.mzb`；追求最快速度选 `.mzf`；追求最小体积选 `.mzx`。详见 [三档对比](/guide/getting-started#三档压缩格式怎么选)。
- **右键菜单解压完窗口为什么自动关闭了？** → 右键快捷操作完成后默认自动关闭窗口，从软件主界面发起的解压不会自动关闭。详见 [Windows 系统集成](/guide/getting-started#windows-系统集成)。
- **合法的高压缩率文件被当成压缩炸弹拦截怎么办？** → 使用命令行 `mizar extract <文件> -d <目录> --allow-high-ratio`。详见 [放行合法的高压缩率文件](/guide/security#放行合法的高压缩率文件)。
