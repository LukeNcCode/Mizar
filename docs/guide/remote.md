# 远程压缩包与鉴权

Mizar 支持直接打开存放在 HTTP / HTTPS / WebDAV 服务器上的 `.mzf`、`.mzb`、`.mzx` 压缩包，无需把整个大文件先下载到本地。

## 工作原理

远程直读依赖 HTTP 标准的 **`Range` 分片请求**（`Accept-Ranges: bytes`）：

1. 打开链接时，Mizar 先拉取压缩包尾部元数据（通常仅几十 KB），即可渲染完整目录树。
2. 搜索正文时，只拉取内置倒排索引块与命中文件对应的少数数据块。
3. 预览或提取单个文件时，只下载该文件所引用的分块，跳过其余数据。
4. 读取过程中会校验服务器返回的 `ETag`，若远程文件在读取中途被覆盖修改，会立即提示重新打开，避免读出拼凑错乱的数据。

::: info 前提条件
目标服务器必须支持 `HTTP Range`（状态码 `206 Partial Content`）。常见对象存储（OSS / S3 / R2）、Nginx、Caddy、WebDAV、OpenList / AList 直链以及内置的 `mizar serve` 均原生支持。
:::

## 身份验证 {#auth}

「打开远程压缩包」弹窗中的 **身份验证** 是给**远程服务器**看的，用来决定你有没有权限访问这个 URL：

| 选项 | 适用场景 | 实际发送的 HTTP 请求头 |
| :--- | :--- | :--- |
| **无** | 公开直链、局域网 `mizar serve`、预签名临时链接 | 不附带鉴权头 |
| **Basic / WebDAV** | 需要账号密码登录的 NAS、WebDAV 网盘（群晖、坚果云、Nextcloud、OpenList / AList WebDAV 等） | `Authorization: Basic <base64(user:pass)>` |
| **Bearer Token** | 不走账号密码、凭访问令牌鉴权的私有文件接口、对象存储代理、GitHub 私有资源或自建鉴权网关 | `Authorization: Bearer <token>` |

### 关于 Bearer Token

如果服务端文档或网盘管理后台给了你一串 Token（例如 API Token、Personal Access Token、JWT 或网关访问令牌），选择 **Bearer Token** 并原样粘贴进去即可，不需要自己手动输入 `Bearer ` 前缀。

如果只是访问公开链接或账号密码登录的 WebDAV，不需要填写 Bearer Token。

::: warning 安全隔离与历史脱敏
- 如果远程 URL 发生跨域名 301/302 重定向（例如跳转到第三方 CDN 域名），Mizar 会自动剥离 `Authorization` 请求头，防止把你的账号密码或 Bearer Token 泄露给跳转目标域名。
- 远程链接保存到「最近打开」列表前，会自动剥离 URL 中的 `user:pass@` 与 `token / key / sig / secret` 等敏感查询参数。
:::

## 压缩包密码与代理

- **压缩包密码（可选）**：用于解密 Mizar 压缩包本身（对应打包时开启的加密保护），与上面的服务器身份验证互不影响。如果远程压缩包本身未加密，留空即可；如果是多钥匙压缩包，输入任一把有效钥匙（主密码或子钥匙）都会只加载对应权限范围的目录。
- **代理（可选）**：默认留空会自动读取当前系统的 Windows 代理配置；如需单独指定，可填写 `http://127.0.0.1:7897` 或 `socks5://127.0.0.1:1080` 等地址。

## 本地与局域网快速测试

如果没有现成的 NAS 或 WebDAV，可以用内置命令行启动一个零配置 HTTP Range 服务器：

```bash
# 仅本机测试（默认监听 127.0.0.1:8765）
mizar serve D:\Archives\docs.mzb

# 局域网共享并开启账号密码保护
mizar serve D:\Archives --bind 0.0.0.0 --port 8765 --auth alice:secret123
```

命令运行后会在终端打印可用的直链 URL，复制到 GUI 的「打开远程压缩包」里即可直接浏览、搜索或挂载。
