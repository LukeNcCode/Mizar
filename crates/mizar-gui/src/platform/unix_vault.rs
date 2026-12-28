//! Cross-platform encrypted vault master-key storage for macOS & Linux.
//!
//! Encrypts `passwords.dat` payloads using authenticated `ChaCha20-Poly1305`
//! with a 256-bit random master key persisted in:
//! - macOS: the user's native Login Keychain (`/usr/bin/security`, secret passed via stdin)
//! - Linux: Desktop Secret Service (`secret-tool`, secret passed via stdin)
//! - Headless/minimal fallback: a `0o600` user-only key file inside the `0o700` app config dir.
//!
//! Safety guarantees:
//! - `unprotect()` is strictly read-only and NEVER generates, overwrites, or caches a new key
//!   when the OS keyring is locked or temporarily unavailable.
//! - Subprocess keyring calls enforce a bounded timeout and kill hung children.
//! - Fallback `.vault.key` uses `create_new(true)` + random nonce + non-destructive commit.

use std::fmt::Write as _;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

const VAULT_MAGIC: &[u8; 4] = b"MZV1";
const VAULT_AAD: &[u8] = b"mizar-vault-v1";
const KEYCHAIN_SERVICE: &str = "io.github.lukenccode.mizar.vault";
const KEYCHAIN_ACCOUNT: &str = "master-key";
const KEYRING_CMD_TIMEOUT: Duration = Duration::from_millis(2500);

static CACHED_MASTER_KEY: Mutex<Option<Zeroizing<[u8; 32]>>> = Mutex::new(None);

enum KeyringLookup {
    Found(Zeroizing<[u8; 32]>),
    /// Keyring is healthy and accessible, but no Mizar entry exists yet.
    NotFound,
    /// Keyring tool/service is not installed or unavailable on this system.
    Unavailable,
    /// Keyring exists but is locked, denied by user, timed out, or errored.
    /// Callers MUST NOT overwrite or fall back to generating a new key.
    Error(String),
}

struct CmdOutcome {
    status_code: Option<i32>,
    success: bool,
    stdout: Zeroizing<Vec<u8>>,
    stderr: Vec<u8>,
}

fn wait_child_bounded(mut child: Child, timeout: Duration) -> Result<CmdOutcome, String> {
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let out_handle = std::thread::spawn(move || {
        let mut buf = Zeroizing::new(Vec::new());
        if let Some(mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_handle.join();
                    let _ = err_handle.join();
                    return Err("OS keyring timed out (keyring may be locked)".to_string());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_handle.join();
                let _ = err_handle.join();
                return Err(format!("Failed polling OS keyring process: {e}"));
            }
        }
    };

    let stdout = out_handle.join().unwrap_or_else(|_| Zeroizing::new(Vec::new()));
    let stderr = err_handle.join().unwrap_or_default();
    Ok(CmdOutcome {
        status_code: status.code(),
        success: status.success(),
        stdout,
        stderr,
    })
}

fn parse_hex_key(raw: &str) -> Option<Zeroizing<[u8; 32]>> {
    let s = raw.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = Zeroizing::new([0u8; 32]);
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn encode_hex_key(key: &[u8; 32]) -> Zeroizing<String> {
    let mut s = Zeroizing::new(String::with_capacity(64));
    for b in key {
        let _ = write!(&mut *s, "{b:02x}");
    }
    s
}

#[cfg(target_os = "macos")]
fn load_os_keyring() -> KeyringLookup {
    let child = match Command::new("/usr/bin/security")
        .args([
            "find-generic-password",
            "-s",
            KEYCHAIN_SERVICE,
            "-a",
            KEYCHAIN_ACCOUNT,
            "-w",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) if e.kind() == ErrorKind::NotFound => return KeyringLookup::Unavailable,
        Err(e) => return KeyringLookup::Error(format!("Failed running macOS Keychain tool: {e}")),
    };

    let out = match wait_child_bounded(child, KEYRING_CMD_TIMEOUT) {
        Ok(o) => o,
        Err(e) => return KeyringLookup::Error(e),
    };
    if out.success {
        if let Ok(text) = std::str::from_utf8(&out.stdout) {
            if let Some(k) = parse_hex_key(text) {
                return KeyringLookup::Found(k);
            }
        }
        return KeyringLookup::Error("Invalid key format returned by macOS Keychain".to_string());
    }
    // macOS `security` exit code 44 == errSecItemNotFound
    if out.status_code == Some(44) {
        return KeyringLookup::NotFound;
    }
    let err_msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
    KeyringLookup::Error(if err_msg.is_empty() {
        format!(
            "macOS Keychain access failed (exit {:?})",
            out.status_code
        )
    } else {
        format!("macOS Keychain access failed: {err_msg}")
    })
}

#[cfg(target_os = "macos")]
fn save_os_keyring(key: &[u8; 32]) -> bool {
    let hex = encode_hex_key(key);
    // Use interactive `-i` mode over stdin so the master key never appears in process args (`ps`).
    // Intentionally omit `-U` so we NEVER overwrite an existing Keychain master key on race.
    let Ok(mut child) = Command::new("/usr/bin/security")
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let mut line = Zeroizing::new(String::with_capacity(160));
        let _ = writeln!(
            &mut *line,
            "add-generic-password -s {KEYCHAIN_SERVICE} -a {KEYCHAIN_ACCOUNT} -w {}",
            hex.as_str()
        );
        let _ = writeln!(&mut *line, "quit");
        if stdin.write_all(line.as_bytes()).is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return false;
        }
    }
    wait_child_bounded(child, KEYRING_CMD_TIMEOUT)
        .map(|o| o.success)
        .unwrap_or(false)
}

#[cfg(not(target_os = "macos"))]
fn load_os_keyring() -> KeyringLookup {
    let child = match Command::new("secret-tool")
        .args([
            "lookup",
            "service",
            KEYCHAIN_SERVICE,
            "account",
            KEYCHAIN_ACCOUNT,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) if e.kind() == ErrorKind::NotFound => return KeyringLookup::Unavailable,
        Err(e) => return KeyringLookup::Error(format!("Failed running secret-tool: {e}")),
    };

    let out = match wait_child_bounded(child, KEYRING_CMD_TIMEOUT) {
        Ok(o) => o,
        Err(e) => return KeyringLookup::Error(e),
    };
    if out.success {
        if let Ok(text) = std::str::from_utf8(&out.stdout) {
            if let Some(k) = parse_hex_key(text) {
                return KeyringLookup::Found(k);
            }
        }
        return KeyringLookup::Error("Invalid key format returned by Secret Service".to_string());
    }
    let err_msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
    // `secret-tool lookup` returns exit code 1 with empty stderr when no matching item exists
    if out.status_code == Some(1) && err_msg.is_empty() {
        return KeyringLookup::NotFound;
    }
    // Common headless/no-D-Bus error strings -> treat as unavailable rather than locked
    let lower = err_msg.to_ascii_lowercase();
    if lower.contains("cannot autolaunch d-bus")
        || lower.contains("no such file or directory")
        || lower.contains("org.freedesktop.secrets")
            && (lower.contains("not provided") || lower.contains("namehasnoowner"))
    {
        return KeyringLookup::Unavailable;
    }
    KeyringLookup::Error(if err_msg.is_empty() {
        format!("Secret Service lookup failed (exit {:?})", out.status_code)
    } else {
        format!("Secret Service lookup failed: {err_msg}")
    })
}

#[cfg(not(target_os = "macos"))]
fn save_os_keyring(key: &[u8; 32]) -> bool {
    let hex = encode_hex_key(key);
    let Ok(mut child) = Command::new("secret-tool")
        .args([
            "store",
            "--label=Mizar Password Vault",
            "service",
            KEYCHAIN_SERVICE,
            "account",
            KEYCHAIN_ACCOUNT,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take() {
        if stdin.write_all(hex.as_bytes()).is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return false;
        }
    }
    wait_child_bounded(child, KEYRING_CMD_TIMEOUT)
        .map(|o| o.success)
        .unwrap_or(false)
}

fn fallback_key_path(config_dir: &Path) -> PathBuf {
    config_dir.join(".vault.key")
}

fn load_file_key(config_dir: &Path) -> Option<Zeroizing<[u8; 32]>> {
    let path = fallback_key_path(config_dir);
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let raw = Zeroizing::new(std::fs::read_to_string(&path).ok()?);
    parse_hex_key(&raw)
}

struct TempKeyCleanup(PathBuf);

impl Drop for TempKeyCleanup {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {
            let _ = std::fs::remove_file(&self.0);
        }
    }
}

/// Persists `key` to `<config_dir>/.vault.key` non-destructively (0o700 dir, 0o600 file,
/// `create_new(true)` + random nonce). If another Mizar instance raced and created
/// `.vault.key` first, returns that winning key instead of overwriting it.
fn save_file_key_non_destructive(
    config_dir: &Path,
    key: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, String> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

    match std::fs::symlink_metadata(config_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err("Refusing to use symlinked or non-directory config path".to_string());
            }
            let _ = std::fs::set_permissions(config_dir, std::fs::Permissions::from_mode(0o700));
        }
        Err(_) => {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(config_dir)
                .map_err(|e| format!("Failed creating config directory: {e}"))?;
        }
    }

    let path = fallback_key_path(config_dir);
    if let Ok(meta) = std::fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() {
            return Err("Refusing to use symlinked .vault.key".to_string());
        }
        if let Some(existing) = load_file_key(config_dir) {
            return Ok(existing);
        }
    }

    let mut nonce_bytes = [0u8; 8];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = u64::from_le_bytes(nonce_bytes);
    let tmp = config_dir.join(format!(".vault.key.tmp.{}.{nonce:016x}", std::process::id()));
    let _cleanup = TempKeyCleanup(tmp.clone());

    let hex = encode_hex_key(key);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("Failed creating vault key temp file: {e}"))?;
    f.write_all(hex.as_bytes())
        .map_err(|e| format!("Failed writing vault key temp file: {e}"))?;
    f.sync_all()
        .map_err(|e| format!("Failed flushing vault key temp file: {e}"))?;
    drop(f);

    // Non-destructive atomic link: fails with AlreadyExists if a sibling process won the race
    match std::fs::hard_link(&tmp, &path) {
        Ok(()) => Ok(Zeroizing::new(*key)),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => load_file_key(config_dir).ok_or_else(|| {
            "Existing .vault.key could not be read after concurrent creation".to_string()
        }),
        Err(_) => {
            // Fallback for filesystems without hardlink support: create_new directly on `.vault.key`
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(mut direct) => {
                    direct
                        .write_all(hex.as_bytes())
                        .and_then(|_| direct.sync_all())
                        .map_err(|e| {
                            let _ = std::fs::remove_file(&path);
                            format!("Failed writing vault key file: {e}")
                        })?;
                    Ok(Zeroizing::new(*key))
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => load_file_key(config_dir)
                    .ok_or_else(|| "Existing .vault.key is unreadable".to_string()),
                Err(e) => Err(format!("Failed committing vault key file: {e}")),
            }
        }
    }
}

/// Strictly read-only lookup used by `unprotect()`.
/// Never creates, overwrites, or caches a fresh random key on failure.
fn load_master_key_readonly(config_dir: Option<PathBuf>) -> Result<Zeroizing<[u8; 32]>, String> {
    let mut cache = CACHED_MASTER_KEY.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ref existing) = *cache {
        return Ok(existing.clone());
    }

    match load_os_keyring() {
        KeyringLookup::Found(k) => {
            *cache = Some(k.clone());
            return Ok(k);
        }
        KeyringLookup::Error(err) => {
            if let Some(ref dir) = config_dir {
                if let Some(k) = load_file_key(dir) {
                    *cache = Some(k.clone());
                    return Ok(k);
                }
            }
            return Err(format!("OS keyring unavailable ({err}); refusing to overwrite vault key"));
        }
        KeyringLookup::NotFound | KeyringLookup::Unavailable => {}
    }

    if let Some(ref dir) = config_dir {
        if let Some(k) = load_file_key(dir) {
            *cache = Some(k.clone());
            return Ok(k);
        }
    }

    Err("Vault master key not found in OS keyring or config directory".to_string())
}

/// Lookup-or-create used ONLY by `protect()` when persisting a new vault.
/// Refuses to overwrite if the OS keyring reported an error (locked/denied/timeout).
fn get_or_create_master_key(config_dir: Option<PathBuf>) -> Result<Zeroizing<[u8; 32]>, String> {
    let mut cache = CACHED_MASTER_KEY.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ref existing) = *cache {
        return Ok(existing.clone());
    }

    let keyring_available = match load_os_keyring() {
        KeyringLookup::Found(k) => {
            *cache = Some(k.clone());
            return Ok(k);
        }
        KeyringLookup::Error(err) => {
            if let Some(ref dir) = config_dir {
                if let Some(k) = load_file_key(dir) {
                    *cache = Some(k.clone());
                    return Ok(k);
                }
            }
            return Err(format!(
                "Cannot initialize vault while OS keyring is locked or errored ({err})"
            ));
        }
        KeyringLookup::NotFound => true,
        KeyringLookup::Unavailable => false,
    };

    if let Some(ref dir) = config_dir {
        if let Some(k) = load_file_key(dir) {
            *cache = Some(k.clone());
            return Ok(k);
        }
    }

    let mut fresh = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *fresh);

    if keyring_available {
        let _ = save_os_keyring(&fresh);
        // Re-read (also resolves multi-instance race where another process stored a key first)
        if let KeyringLookup::Found(winner) = load_os_keyring() {
            *cache = Some(winner.clone());
            return Ok(winner);
        }
    }

    let dir = config_dir.ok_or_else(|| {
        "OS keyring unavailable and unable to locate user config directory".to_string()
    })?;
    let committed = save_file_key_non_destructive(&dir, &fresh)?;
    *cache = Some(committed.clone());
    Ok(committed)
}

pub fn protect(plaintext: &[u8], config_dir: Option<PathBuf>) -> Result<Vec<u8>, String> {
    let master = get_or_create_master_key(config_dir)?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&*master));
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: VAULT_AAD,
            },
        )
        .map_err(|_| "Failed encrypting password vault payload".to_string())?;

    let mut out = Vec::with_capacity(VAULT_MAGIC.len() + nonce_bytes.len() + ciphertext.len());
    out.extend_from_slice(VAULT_MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn unprotect(blob: &[u8], config_dir: Option<PathBuf>) -> Result<Zeroizing<Vec<u8>>, String> {
    if blob.len() < VAULT_MAGIC.len() + 12 + 16 || &blob[..4] != VAULT_MAGIC {
        return Err("Corrupt or unrecognized vault encryption header".to_string());
    }
    let master = load_master_key_readonly(config_dir)?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&*master));
    let nonce = Nonce::from_slice(&blob[4..16]);
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &blob[16..],
                aad: VAULT_AAD,
            },
        )
        .map_err(|_| "Failed decrypting password vault (key mismatch or tampered file)".to_string())?;
    Ok(Zeroizing::new(plaintext))
}
