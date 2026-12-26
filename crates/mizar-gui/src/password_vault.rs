use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::platform;
use crate::state::create_private_dir_all;

const VAULT_MAGIC: &[u8; 5] = b"MZPW1";
const MAX_SAVED_PASSWORDS: usize = 64;
const MAX_PATHS_PER_ENTRY: usize = 8;

#[derive(Clone, Serialize, Deserialize)]
struct SavedPasswordRecord {
    id: u64,
    password: String,
    #[serde(default)]
    hint: String,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    last_used: i64,
}

impl Drop for SavedPasswordRecord {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl fmt::Debug for SavedPasswordRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SavedPasswordRecord")
            .field("id", &self.id)
            .field("password", &"[REDACTED]")
            .field("hint", &self.hint)
            .field("paths_len", &self.paths.len())
            .field("last_used", &self.last_used)
            .finish()
    }
}

#[derive(Default, Serialize, Deserialize)]
struct VaultDisk {
    next_id: u64,
    entries: Vec<SavedPasswordRecord>,
}

/// Public DTO returned to the WebView — intentionally omits plaintext passwords so bulk listing
/// never exposes all saved secrets to JS memory. Use `reveal_saved_password(id)` on demand.
#[derive(Debug, Clone, Serialize)]
pub struct SavedPasswordDto {
    pub id: u64,
    pub hint: String,
    pub path_count: usize,
    pub last_used: i64,
}

pub struct PasswordVault {
    disk: VaultDisk,
    persist_path: Option<PathBuf>,
    /// Set when an existing non-empty `passwords.dat` failed to decrypt/parse; prevents
    /// accidental overwriting of user data until explicitly cleared.
    corrupt_locked: bool,
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn normalize_path_key(path: &Path) -> String {
    let s = std::fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .replace('/', "\\");
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    #[cfg(windows)]
    {
        stripped.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        stripped.to_string()
    }
}

fn atomic_replace_vault(tmp: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "kernel32")]
        extern "system" {
            fn MoveFileExW(
                lp_existing_file_name: *const u16,
                lp_new_file_name: *const u16,
                dw_flags: u32,
            ) -> i32;
        }
        const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
        const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
        let src_w: Vec<u16> = tmp
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let dst_w: Vec<u16> = dst
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let ok = unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok != 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(tmp, dst)
    }
}

impl PasswordVault {
    pub fn load() -> Self {
        if !platform::capabilities().supports_secret_storage {
            return Self {
                disk: VaultDisk {
                    next_id: 1,
                    entries: Vec::new(),
                },
                persist_path: None,
                corrupt_locked: false,
            };
        }
        let path = platform::config_dir().map(|d| d.join("passwords.dat"));
        Self::load_from(path)
    }

    fn load_from(path: Option<PathBuf>) -> Self {
        let Some(ref p) = path else {
            return Self {
                disk: VaultDisk {
                    next_id: 1,
                    entries: Vec::new(),
                },
                persist_path: None,
                corrupt_locked: false,
            };
        };
        match std::fs::read(p) {
            Ok(raw) if !raw.is_empty() => {
                let parsed = raw
                    .strip_prefix(VAULT_MAGIC)
                    .and_then(|payload| platform::unprotect_secret_bytes(payload).ok())
                    .and_then(|plain| serde_json::from_slice::<VaultDisk>(&plain).ok());
                match parsed {
                    Some(disk) => Self {
                        disk,
                        persist_path: path,
                        corrupt_locked: false,
                    },
                    None => Self {
                        disk: VaultDisk {
                            next_id: 1,
                            entries: Vec::new(),
                        },
                        persist_path: path,
                        corrupt_locked: true,
                    },
                }
            }
            _ => Self {
                disk: VaultDisk {
                    next_id: 1,
                    entries: Vec::new(),
                },
                persist_path: path,
                corrupt_locked: false,
            },
        }
    }

    fn save_disk(&self, disk: &VaultDisk) -> Result<(), String> {
        if self.corrupt_locked {
            return Err("密码库文件无法解密或已损坏，请先清空重置后再保存".to_string());
        }
        let Some(ref path) = self.persist_path else {
            return Err("无法定位密码库存储路径".to_string());
        };
        if let Some(parent) = path.parent() {
            create_private_dir_all(parent)
                .map_err(|e| format!("创建密码库目录失败：{e}"))?;
        }
        let plain_raw =
            serde_json::to_vec(disk).map_err(|e| format!("序列化密码库失败：{e}"))?;
        let plain = Zeroizing::new(plain_raw);
        let protected = platform::protect_secret_bytes(&plain)
            .map_err(|e| format!("加密保存密码库失败：{e}"))?;
        let mut out = Vec::with_capacity(VAULT_MAGIC.len() + protected.len());
        out.extend_from_slice(VAULT_MAGIC);
        out.extend_from_slice(&protected);

        let salt = mizar_crypto::generate_salt();
        let nonce = u64::from_le_bytes(salt[..8].try_into().unwrap());
        let tmp = path.with_extension(format!("tmp.{}.{:016x}", std::process::id(), nonce));

        let write_res = {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            opts.open(&tmp)
                .and_then(|mut f| f.write_all(&out).and_then(|_| f.sync_all()))
        };
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("写入密码库临时文件失败：{e}"));
        }
        if let Err(e) = atomic_replace_vault(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("提交密码库文件失败：{e}"));
        }
        Ok(())
    }

    pub fn record(
        &mut self,
        password: &str,
        archive_path: Option<&Path>,
        custom_hint: Option<&str>,
    ) -> Result<(), String> {
        if password.is_empty() || !platform::capabilities().supports_secret_storage {
            return Err("当前环境不支持安全密码存储或密码为空".to_string());
        }
        if self.corrupt_locked {
            return Err("密码库文件无法解密或已损坏，请先清空重置后再保存".to_string());
        }
        let now = now_unix();
        let path_key = archive_path.map(normalize_path_key);
        let derived_hint = custom_hint
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| {
                archive_path
                    .and_then(|p| p.file_name())
                    .and_then(|n| n.to_str())
                    .map(ToString::to_string)
            })
            .unwrap_or_default();

        let mut next = VaultDisk {
            next_id: self.disk.next_id,
            entries: self
                .disk
                .entries
                .iter()
                .map(|r| SavedPasswordRecord {
                    id: r.id,
                    password: r.password.clone(),
                    hint: r.hint.clone(),
                    paths: r.paths.clone(),
                    last_used: r.last_used,
                })
                .collect(),
        };

        if let Some(rec) = next.entries.iter_mut().find(|r| r.password == password) {
            rec.last_used = now;
            if let Some(h) = custom_hint.map(str::trim).filter(|s| !s.is_empty()) {
                rec.hint = h.to_string();
            } else if rec.hint.is_empty() && !derived_hint.is_empty() {
                rec.hint = derived_hint;
            }
            if let Some(pk) = path_key {
                rec.paths.retain(|p| p != &pk);
                rec.paths.insert(0, pk);
                rec.paths.truncate(MAX_PATHS_PER_ENTRY);
            }
        } else {
            let id = next.next_id.max(1);
            next.next_id = id + 1;
            let paths = path_key.into_iter().collect();
            next.entries.push(SavedPasswordRecord {
                id,
                password: password.to_string(),
                hint: derived_hint,
                paths,
                last_used: now,
            });
        }

        next.entries
            .sort_by(|a, b| b.last_used.cmp(&a.last_used).then_with(|| b.id.cmp(&a.id)));
        next.entries.truncate(MAX_SAVED_PASSWORDS);
        self.save_disk(&next)?;
        self.disk = next;
        Ok(())
    }

    /// Returns candidate passwords ordered with exact-path matches first (capped at 4),
    /// followed by up to `max_fallback` most-recently-used saved passwords.
    pub fn candidates_for(&self, archive_path: &Path, max_fallback: usize) -> Vec<Zeroizing<String>> {
        const MAX_EXACT_CANDIDATES: usize = 4;
        let key = normalize_path_key(archive_path);
        let mut out: Vec<Zeroizing<String>> = Vec::new();
        let mut exact_ids: Vec<u64> = Vec::new();

        for rec in &self.disk.entries {
            if exact_ids.len() >= MAX_EXACT_CANDIDATES {
                break;
            }
            if rec.paths.iter().any(|p| p == &key) {
                out.push(Zeroizing::new(rec.password.clone()));
                exact_ids.push(rec.id);
            }
        }
        let mut added_fallback = 0usize;
        for rec in &self.disk.entries {
            if added_fallback >= max_fallback {
                break;
            }
            if !exact_ids.contains(&rec.id) {
                out.push(Zeroizing::new(rec.password.clone()));
                added_fallback += 1;
            }
        }
        out
    }

    pub fn list_dtos(&self) -> Vec<SavedPasswordDto> {
        self.disk
            .entries
            .iter()
            .map(|r| SavedPasswordDto {
                id: r.id,
                hint: r.hint.clone(),
                path_count: r.paths.len(),
                last_used: r.last_used,
            })
            .collect()
    }

    pub fn reveal_password(&self, id: u64) -> Option<Zeroizing<String>> {
        self.disk
            .entries
            .iter()
            .find(|r| r.id == id)
            .map(|r| Zeroizing::new(r.password.clone()))
    }

    pub fn delete(&mut self, id: u64) -> Result<(), String> {
        if self.corrupt_locked {
            return Err("密码库文件无法解密或已损坏，请先清空重置".to_string());
        }
        let before = self.disk.entries.len();
        let next = VaultDisk {
            next_id: self.disk.next_id,
            entries: self
                .disk
                .entries
                .iter()
                .filter(|r| r.id != id)
                .map(|r| SavedPasswordRecord {
                    id: r.id,
                    password: r.password.clone(),
                    hint: r.hint.clone(),
                    paths: r.paths.clone(),
                    last_used: r.last_used,
                })
                .collect(),
        };
        if next.entries.len() != before {
            self.save_disk(&next)?;
            self.disk = next;
        }
        Ok(())
    }

    pub fn clear(&mut self) -> Result<(), String> {
        let was_locked = self.corrupt_locked;
        self.corrupt_locked = false;
        let empty = VaultDisk {
            next_id: 1,
            entries: Vec::new(),
        };
        if let Err(e) = self.save_disk(&empty) {
            self.corrupt_locked = was_locked;
            return Err(e);
        }
        self.disk = empty;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_or_platform_secret_roundtrip_works() {
        let msg = b"mizar-secret-payload-2026";
        if platform::capabilities().supports_secret_storage {
            let blob = platform::protect_secret_bytes(msg).unwrap();
            let back = platform::unprotect_secret_bytes(&blob).unwrap();
            assert_eq!(back.as_slice(), msg);
        } else {
            // Non-Windows platforms without OS keystore must fail closed rather than storing cleartext!
            assert!(platform::protect_secret_bytes(msg).is_err());
        }
    }

    #[test]
    fn vault_prioritizes_exact_path_dedups_and_persists() {
        if !platform::capabilities().supports_secret_storage {
            return;
        }
        let dir = std::env::temp_dir().join(format!("mizar-vault-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("passwords.dat");

        let p1 = dir.join("alpha.zip");
        let p2 = dir.join("beta.7z");

        {
            let mut v = PasswordVault::load_from(Some(file.clone()));
            v.record("pw_alpha", Some(&p1), None).unwrap();
            v.record("pw_beta", Some(&p2), Some("Beta Archive")).unwrap();
            v.record("pw_common", None, Some("Common")).unwrap();
            assert_eq!(v.list_dtos().len(), 3);

            // Exact path p1 must come FIRST even though pw_common was added later
            let cands = v.candidates_for(&p1, 1);
            assert_eq!(cands.len(), 2);
            assert_eq!(cands[0].as_str(), "pw_alpha");

            let id0 = v.list_dtos()[0].id;
            assert!(v.reveal_password(id0).is_some());
        }

        // Reload from disk (verifies DPAPI persistence & atomic replace!)
        let mut reloaded = PasswordVault::load_from(Some(file.clone()));
        assert_eq!(reloaded.list_dtos().len(), 3);
        let first_id = reloaded.list_dtos()[0].id;
        reloaded.delete(first_id).unwrap();
        assert_eq!(reloaded.list_dtos().len(), 2);
        reloaded.clear().unwrap();
        assert_eq!(reloaded.list_dtos().len(), 0);

        // Corrupted vault file must fail closed on record/delete until explicitly cleared
        std::fs::write(&file, b"CORRUPT_HEADER_DATA").unwrap();
        let mut broken = PasswordVault::load_from(Some(file));
        assert!(broken.record("pw_new", None, None).is_err());
        assert_eq!(broken.list_dtos().len(), 0);
        assert!(broken.delete(1).is_err());
        broken.clear().unwrap();
        broken.record("pw_after_reset", None, None).unwrap();
        assert_eq!(broken.list_dtos().len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
