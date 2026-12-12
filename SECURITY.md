# Security Policy

## Cryptographic Design Principles

Mizar follows **Kerckhoffs's Principle**: the security of an encrypted archive relies solely on the user's passphrase, never on keeping the source code or format secret.

- **Key Derivation**: Argon2id (`Standard`: 64 MiB / 3 iters / 4 lanes; `High`: 256 MiB / 4 iters / 4 lanes) with a fresh 128-bit cryptographic random salt per archive.
- **Authenticated Encryption**: XChaCha20-Poly1305 with fresh 192-bit random nonces per chunk and section. Each chunk's AAD binds `(salt, "chunk", chunk_id, codec, raw_len)` to prevent cross-archive or cross-chunk replay/swap attacks.
- **Integrity & Anti-Downgrade**:
  - `FileHeader.key_verifier` is a keyed BLAKE3 MAC over header bytes `0..48` (`encryption_mode`, `tier`, `flags`, KDF parameters, `salt`, `created_at`).
  - `SnapshotFooter.root_hash` is a keyed BLAKE3 MAC in encrypted modes covering the header, metadata sections, and `prev_footer_offset`.
  - Both `ContentOnly` and `FullStealth` modes strictly encrypt `IndexDir` and all `IndexBucket` sections; `FullStealth` additionally encrypts `ChunkTable` and `Manifest` and rejects any `encrypted = 0` section downgrade.
- **Runtime Defenses**: Path traversal / Zip-Slip sanitization (including NTFS symlink/junction checks), Zip-Bomb expansion-ratio & total-size circuit breakers, bounded 128 MiB LZMA2 stream decoder memory, 256 MiB windowed parallel extraction, and automatic `Zeroize` scrubbing of secrets in RAM.

## Reporting a Vulnerability

If you discover a security vulnerability in Mizar (format parser crash, OOM, Zip-Slip/Zip-Bomb bypass, cryptographic flaw, or shell extension memory safety issue):

1. Please **do not** open a public issue with exploit details before coordination.
2. Use GitHub's private **Security Advisories** ("Report a vulnerability") on this repository, or email the maintainer directly.
3. Include a minimal reproduction archive or test case if possible. Confirmed issues will be patched promptly with regression tests in `crates/mizar-core/tests/`.
