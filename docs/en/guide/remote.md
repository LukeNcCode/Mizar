# Remote Archives & Authentication

Mizar opens `.mzf`, `.mzb`, and `.mzx` archives hosted on HTTP, HTTPS, or WebDAV servers directly over the network without downloading the entire file first.

## How It Works

Remote reading relies on standard HTTP **`Range` requests** (`Accept-Ranges: bytes`):

1. Opening a URL fetches only the archive trailer metadata (typically tens of KB) to display the full directory tree.
2. Full-text search fetches only the compact inverted index and chunks matching hit files.
3. Previewing or extracting a single file downloads only the chunks referenced by that file.
4. Mizar validates the server's `ETag` across reads and warns immediately if the remote file is overwritten mid-session.

::: info Server Requirement
The host must support HTTP byte ranges (`206 Partial Content`). Object storage (S3 / R2 / OSS), Nginx, Caddy, WebDAV servers, OpenList / AList direct links, and the built-in `mizar serve` all support it out of the box.
:::

## Authentication {#auth}

The **Authentication** selector in the **Open Remote Archive** dialog authenticates against the **remote server** (controlling whether you are allowed to read the URL):

| Option | When to Use | HTTP Header Sent |
| :--- | :--- | :--- |
| **None** | Public direct links, local `mizar serve`, pre-signed URLs | None |
| **Basic / WebDAV** | Servers using username + password (Synology/NAS, WebDAV cloud drives, Nextcloud, OpenList / AList WebDAV) | `Authorization: Basic <base64(user:pass)>` |
| **Bearer Token** | Private endpoints authenticated by an access token string instead of username/password (file APIs, private GitHub tokens, authenticated object-storage proxies, custom gateways) | `Authorization: Bearer <token>` |

### About Bearer Token

If your server, storage proxy, or API provides a token string (such as an API token, Personal Access Token, or JWT), select **Bearer Token** and paste the token directly—do not manually prepend `Bearer `.

If you are opening a public URL or username/password WebDAV share, leave authentication on **None** or **Basic / WebDAV**.

::: warning Cross-Origin Credential Isolation & History Sanitization
- When a remote URL responds with a cross-origin HTTP redirect (e.g., to a separate CDN host), Mizar automatically strips `Authorization` headers so credentials or Bearer Tokens are never leaked to third-party origins.
- Before saving remote URLs to local recent history, Mizar strips embedded `user:pass@` credentials and sensitive query parameters (`token`, `key`, `sig`, `secret`, etc.).
:::

## Archive Password & Proxy

- **Archive Password (optional)**: Decrypts the Mizar archive itself when it was packed with encryption. This is independent of server authentication—leave it blank for unencrypted archives. For MultiScope archives, entering any valid key exposes only that key's authorized directories.
- **Proxy (optional)**: Leave blank to follow the system proxy automatically, or specify a custom URL such as `http://127.0.0.1:7897` or `socks5://127.0.0.1:1080`.

## Quick Local & LAN Testing

Test remote direct-read without setting up a NAS using the built-in HTTP Range server:

```bash
# Local loopback only (default: 127.0.0.1:8765)
mizar serve D:\Archives\docs.mzb

# Share on LAN with HTTP Basic Auth
mizar serve D:\Archives --bind 0.0.0.0 --port 8765 --auth alice:secret123
```

Paste the printed URL into **Open Remote Archive** in the GUI to browse, search, extract selectively, or mount as a virtual drive.
