# Encryption & Security

## Encryption Modes

Mizar derives keys with `Argon2id` and authenticates every data chunk with `XChaCha20-Poly1305` (AEAD). Three encryption modes are available when packing:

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

## Zip-Bomb & Malformed Archive Protection

When opening or extracting untrusted archives (`.zip`, `.7z`, `.rar`, `.tar`, `.tar.gz`, and native Mizar formats), Mizar enforces multiple safeguards, automatically rolls back any newly created files and folders on abort, and displays a prominent alert modal:

1. **Declared Size & Ratio Caps**: Rejects archives exceeding `100 GiB` total output or `1000x` expansion ratio by default.
2. **Streaming Byte Caps**: Even when headers omit uncompressed sizes (such as GZIP/TAR streams), streaming decompression enforces a real-time byte cap derived from archive size and safety ratio.
3. **Overlapping-Entry ZIP Bomb Detection**: Detects non-recursive overlapping ZIP bombs where summed entry compressed sizes exceed the physical archive size.
4. **Magic-Byte Format Diagnostics**: When a file is truncated, missing ZIP EOCD, or renamed from another format (e.g., `.gz`, `.rar`, or HTML saved as `.zip`), Mizar inspects its header bytes and reports the actual format mismatch.
5. **Path & Execution Guards**: Blocks `../` traversal (Zip-Slip) and reserved Windows device names; opening files with the OS default handler from inside Mizar blocks executables, scripts (`.exe`, `.bat`, `.ps1`, `.vbs`, `.scr`), and macro-enabled Office formats.
6. **Integrity Verification**: Running **Verify** validates every chunk's AEAD tag and file hash to detect corruption or tampering.

### Allowing Legitimate High-Ratio Data

If you know an archive contains legitimate sparse or highly compressible data (e.g., zero-filled disk images exceeding `1000x` ratio), extract it from the CLI with `--allow-high-ratio` (and optionally `--max-size`):

```bash
mizar extract sparse_image.zip -d ./out --allow-high-ratio
```
