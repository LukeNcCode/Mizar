//! Cross-platform encrypted vault master-key storage for macOS & Linux.
//!
//! Encrypts `passwords.dat` payloads using authenticated `ChaCha20-Poly1305`
//! with a 256-bit random master key persisted in:
//! - macOS: the user's native Login Keychain (`/usr/bin/security -i`, secret passed via stdin)
//! - Linux: Desktop Secret Service (`secret-tool`, secret passed via stdin)
//! - Headless/minimal fallback: a `0o600` user-only key file inside the `0o700` app config dir.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

const VAULT_MAGIC: &[u8; 4] = b"MZV1";
const VAULT_AAD: &[u8] = b"mizar-vault-v1";
const KEYCHAIN_SERVICE: &str = "io.github.lukenccode.mizar.vault";
const KEYCHAIN_ACCOUNT: &str = "master-key";

static CACHED_MASTER_KEY: Mutex<Option<Zeroizing<[u8; 32]>>> = Mutex::new(None);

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
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[cfg(target_os = "macos")]
fn load_os_keyring() -> Option<Zeroizing<[u8; 32]>> {
    let out = Command::new("/usr/bin/security")
        .args([
            "find-generic-password",
            "-s",
            KEYCHAIN_SERVICE,
            "-a",
            KEYCHAIN_ACCOUNT,
            "-w",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = Zeroizing::new(String::from_utf8(out.stdout).ok()?);
    parse_hex_key(&text)
}

#[cfg(target_os = "macos")]
fn save_os_keyring(key: &[u8; 32]) -> bool {
    let hex = encode_hex_key(key);
    // Use interactive `-i` mode over stdin so the master key never appears in process args (`ps`).
    let Ok(mut child) = Command::new("/usr/bin/security")
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let line = Zeroizing::new(format!(
            "add-generic-password -U -s {KEYCHAIN_SERVICE} -a {KEYCHAIN_ACCOUNT} -w {}\n",
            hex.as_str()
        ));
        if stdin.write_all(line.as_bytes()).is_err() {
            let _ = child.wait();
            return false;
        }
    }
    child.wait().map(|s| s.success()).unwrap_or(false)
}

#[cfg(not(target_os = "macos"))]
fn load_os_keyring() -> Option<Zeroizing<[u8; 32]>> {
    let out = Command::new("secret-tool")
        .args([
            "lookup",
            "service",
            KEYCHAIN_SERVICE,
            "account",
            KEYCHAIN_ACCOUNT,
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = Zeroizing::new(String::from_utf8(out.stdout).ok()?);
    parse_hex_key(&text)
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
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take() {
        if stdin.write_all(hex.as_bytes()).is_err() {
            let _ = child.wait();
            return false;
        }
    }
    child.wait().map(|s| s.success()).unwrap_or(false)
}

fn fallback_key_path(config_dir: &Path) -> PathBuf {
    config_dir.join(".vault.key")
}

fn load_file_key(config_dir: &Path) -> Option<Zeroizing<[u8; 32]>> {
    let path = fallback_key_path(config_dir);
    let raw = Zeroizing::new(std::fs::read_to_string(&path).ok()?);
    parse_hex_key(&raw)
}

fn save_file_key(config_dir: &Path, key: &[u8; 32]) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

    if !config_dir.exists() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(config_dir)
            .map_err(|e| format!("Failed creating config directory: {e}"))?;
    }
    let path = fallback_key_path(config_dir);
    let tmp = config_dir.join(format!(".vault.key.tmp.{}", std::process::id()));
    let hex = encode_hex_key(key);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("Failed creating vault key file: {e}"))?;
    f.write_all(hex.as_bytes())
        .map_err(|e| format!("Failed writing vault key file: {e}"))?;
    f.sync_all()
        .map_err(|e| format!("Failed flushing vault key file: {e}"))?;
    drop(f);
    std::fs::rename(&tmp, &path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("Failed committing vault key file: {e}")
    })
}

fn get_or_create_master_key(config_dir: Option<PathBuf>) -> Result<Zeroizing<[u8; 32]>, String> {
    let mut cache = CACHED_MASTER_KEY.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ref existing) = *cache {
        return Ok(existing.clone());
    }

    if let Some(k) = load_os_keyring() {
        *cache = Some(k.clone());
        return Ok(k);
    }
    if let Some(ref dir) = config_dir {
        if let Some(k) = load_file_key(dir) {
            *cache = Some(k.clone());
            return Ok(k);
        }
    }

    let mut fresh = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *fresh);
    let stored_in_keyring =
        save_os_keyring(&fresh) && load_os_keyring().map(|k| *k == *fresh).unwrap_or(false);
    if !stored_in_keyring {
        let dir = config_dir.ok_or_else(|| {
            "OS keyring unavailable and unable to locate user config directory".to_string()
        })?;
        save_file_key(&dir, &fresh)?;
    }
    *cache = Some(fresh.clone());
    Ok(fresh)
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
    let master = get_or_create_master_key(config_dir)?;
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
