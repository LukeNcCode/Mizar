# Encryption & Security

## Native Mizar Encryption Modes

Mizar derives keys with `Argon2id` and authenticates every data chunk with `XChaCha20-Poly1305` (AEAD). Three encryption modes are available when packing `.mzf / .mzb / .mzx`:

| Mode | Filenames & Tree | File Contents & Index | Typical Use |
| :--- | :--- | :--- | :--- |
| **Stealth (default)** | Encrypted and hidden until unlocked | Fully encrypted | Private backups and confidential sharing |
| **Content Only** | Visible without password | File payloads and search index encrypted | Share recognizable directory listings while protecting contents |
| **MultiScope (Multi-Key)** | Each key only decrypts its authorized paths | Isolated per-scope data keys | Distribute one archive where different recipients unlock different folders |

### MultiScope & KeyRing Management

In **MultiScope** mode, packing creates one **Master Password** (full access) plus up to 63 **Scoped Keys** restricted to chosen files or folders:

- Each compartment is encrypted with an independent Data Encryption Key (DEK); a scoped key cannot cryptographically decrypt filenames, payloads, or index entries outside its scope.
- Opening the archive with the Master password allows **adding, resetting, or revoking scoped keys in place** by updating only the trailer metadata, without recompressing payload data.
- Single-key encrypted archives also support zero-recompression password rotation.

::: tip High-Strength KDF
Enabling **High-Security Argon2id (256 MiB RAM)** slightly increases unlock time by a few hundred milliseconds while substantially raising the cost of offline brute-force attacks.
:::

## Encrypted Legacy Archives & Conversion {#encrypted-legacy-archives-conversion}

Both **New Archive** and the right-click **Compress To...** dialog also support creating password-protected `.zip` and `.7z` archives:

| Format & Mode | Encryption Details | Compatibility & Guidance |
| :--- | :--- | :--- |
| **`.zip` Compatible (ZipCrypto, default)** | Streaming PKWARE ZipCrypto with a fresh 11-byte CSPRNG encryption header and real local file timestamps | **Extracts natively in Windows 11/10 File Explorer** without extra tools; weaker than AES, best for compatibility sharing |
| **`.zip` Strong (WinZip AES-256)** | PBKDF2 + AES-256-CTR + HMAC-SHA1 | Strong authenticated encryption for recipients using Mizar, 7-Zip, WinRAR, or Bandizip (built-in Windows Explorer does not support AES-256 ZIP) |
| **`.7z` (AES-256-SHA256)** | Streaming writer with `2^19` (524,288) SHA-256 key-derivation rounds, fresh 16-byte random salt & IV per block and header, **mandatory encrypted header hiding all filenames** | Strong encryption with filename hiding and high compression, compatible with standard 7-Zip |
| **`.tar.gz`** | Format has no built-in encryption | Pick `.mzb`, `.7z`, or `.zip` when password protection is needed |

When converting an encrypted archive via **Convert Format...**, check **Keep original password (encrypted output)** to preserve protection on the output archive. MultiScope archives must be unlocked with the Master password before conversion so inaccessible compartments are not omitted.

## Local Password Vault

Enable **Remember Archive Passwords** under **Settings → Passwords** to save passwords when unlocking or packing archives and automatically try saved entries on future open or right-click extract operations:

- **OS-Protected Storage**: On Windows, saved passwords are encrypted per-user with **Windows DPAPI** and persisted atomically to local disk—never synced or uploaded. In-memory buffers are scrubbed with `Zeroize`.
- **Reveal on Demand**: The settings list masks all entries by default and only decrypts an individual password when you explicitly click **Show**, clearing revealed text immediately when the modal closes.
- **Fail-Closed Cross-Platform Default**: Platforms without native OS secret storage wired up yet disable local password persistence by default rather than writing plaintext.

## Zip-Bomb & Malformed Archive Protection

When opening or extracting untrusted archives (`.zip`, `.7z`, `.rar`, `.tar`, `.tar.gz`, `.tar.xz`, `.tar.zst`, and native Mizar formats), Mizar enforces multiple safeguards, automatically rolls back any newly created files and folders on abort, and displays a prominent alert modal:

1. **Declared Size & Ratio Caps**: Rejects archives exceeding `100 GiB` total output or `1000x` expansion ratio by default.
2. **Streaming Byte Caps & OOM Preflight**: Enforces real-time streaming byte budgets across `.zip`, `.7z`, `.rar`, `.tar`, multi-member `.tar.gz`, concatenated `.tar.xz` (128 MiB decoder memory cap), and `.tar.zst`. `.7z` headers are preflight-validated (`<= 64 MiB`), and `.rar` enforces a `128 MiB` dictionary cap with streaming extraction.
3. **Overlapping-Entry, Malformed Header & Atomic Overwrite Guards**: Detects overlapping ZIP bombs, malformed ZIP AES lengths, and case-colliding paths; overwriting existing files writes to a sibling temp file first and atomically swaps on success so aborted extractions never corrupt existing data.
4. **Magic-Byte Format Diagnostics**: When a file is truncated, missing ZIP EOCD, or renamed from another format (e.g., `.gz`, `.rar`, or HTML saved as `.zip`), Mizar inspects its header bytes and reports the actual format mismatch.
5. **Path & Execution Guards**: Blocks `../` traversal (Zip-Slip), symlink escapes, and reserved Windows device names; opening files with the OS default handler from inside Mizar restricts launches to a safe allowlist (blocking executables, scripts, macro Office files, `.html`, `.svg`, `.xml`, etc.) and applies Windows Mark-of-the-Web (MotW).
6. **Integrity Verification & URL Sanitization**: Running **Verify** validates every chunk's AEAD tag and file hash; remote URLs saved to recent history strip embedded `user:pass@` credentials and sensitive query parameters (`token`, `key`, `sig`, `secret`, etc.).

### Allowing Legitimate High-Ratio Data

If you know an archive contains legitimate sparse or highly compressible data (e.g., zero-filled disk images exceeding `1000x` ratio), extract it from the CLI with `--allow-high-ratio` (and optionally `--max-size`):

```bash
mizar extract sparse_image.zip -d ./out --allow-high-ratio
```
