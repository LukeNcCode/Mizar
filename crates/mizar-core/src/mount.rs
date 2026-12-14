use std::path::PathBuf;
use std::sync::Arc;

use crate::{MizarArchive, MizarError};

/// Information about an active mounted read-only virtual drive.
#[derive(Debug, Clone)]
pub struct MountInfo {
    pub drive_letter: char,
    pub drive_root: String,
    pub mount_dir: PathBuf,
    pub file_count: usize,
    pub archive_label: String,
}

#[cfg(all(windows, feature = "mount"))]
mod win_impl {
    use super::*;
    use std::collections::BTreeMap;
    use std::ffi::c_void;
    use std::fs;
    use std::mem::{offset_of, size_of};
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};

    use windows::core::{GUID, PCWSTR};
    use windows::Win32::Foundation::{NTSTATUS, STATUS_ACCESS_DENIED, STATUS_SUCCESS, STATUS_UNSUCCESSFUL};
    use windows::Win32::Storage::CloudFilters::{
        CfConnectSyncRoot, CfCreatePlaceholders, CfDisconnectSyncRoot, CfExecute,
        CfRegisterSyncRoot, CfUnregisterSyncRoot, CF_CALLBACK_INFO, CF_CALLBACK_PARAMETERS,
        CF_CALLBACK_REGISTRATION, CF_CALLBACK_TYPE_FETCH_DATA, CF_CALLBACK_TYPE_NONE,
        CF_CALLBACK_TYPE_NOTIFY_DELETE, CF_CALLBACK_TYPE_NOTIFY_RENAME, CF_CONNECTION_KEY,
        CF_CONNECT_FLAG_NONE, CF_CREATE_FLAG_NONE, CF_FS_METADATA, CF_HARDLINK_POLICY_NONE,
        CF_HYDRATION_POLICY, CF_HYDRATION_POLICY_MODIFIER_STREAMING_ALLOWED,
        CF_HYDRATION_POLICY_PARTIAL, CF_INSYNC_POLICY_NONE, CF_OPERATION_ACK_DELETE_FLAG_NONE,
        CF_OPERATION_ACK_RENAME_FLAG_NONE, CF_OPERATION_INFO, CF_OPERATION_PARAMETERS,
        CF_OPERATION_PARAMETERS_0, CF_OPERATION_PARAMETERS_0_2, CF_OPERATION_PARAMETERS_0_3,
        CF_OPERATION_PARAMETERS_0_6, CF_OPERATION_TRANSFER_DATA_FLAG_NONE,
        CF_OPERATION_TYPE_ACK_DELETE, CF_OPERATION_TYPE_ACK_RENAME,
        CF_OPERATION_TYPE_TRANSFER_DATA, CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC,
        CF_PLACEHOLDER_CREATE_INFO, CF_PLACEHOLDER_MANAGEMENT_POLICY_DEFAULT,
        CF_POPULATION_POLICY, CF_POPULATION_POLICY_FULL, CF_POPULATION_POLICY_MODIFIER_NONE,
        CF_REGISTER_FLAG_DISABLE_ON_DEMAND_POPULATION_ON_ROOT, CF_SYNC_POLICIES,
        CF_SYNC_REGISTRATION,
    };
    use windows::Win32::Storage::FileSystem::{
        DefineDosDeviceW, GetLogicalDrives, SetFileAttributesW, DDD_REMOVE_DEFINITION,
        FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY, FILE_BASIC_INFO,
    };

    const MIZAR_PROVIDER_GUID: GUID = GUID::from_u128(0x9a7e4c91_5b3d_4f2a_9e81_7c6d5e4f3a99);
    static MOUNT_SEQ: AtomicU64 = AtomicU64::new(1);

    struct MountContext {
        archive: Arc<MizarArchive>,
    }

    /// Active handle for a mounted Windows Cloud Filter virtual drive (`M:\`).
    /// Unmounts automatically on `unmount()` or `Drop` (zero leftover files or drive letters).
    pub struct MountedDrive {
        info: MountInfo,
        conn_key: CF_CONNECTION_KEY,
        ctx_ptr: *mut MountContext,
        unmounted: bool,
    }

    unsafe impl Send for MountedDrive {}
    unsafe impl Sync for MountedDrive {}

    impl MountedDrive {
        pub fn info(&self) -> &MountInfo {
            &self.info
        }

        pub fn unmount(&mut self) -> Result<(), MizarError> {
            if self.unmounted {
                return Ok(());
            }
            self.unmounted = true;

            let drive_dev = wide(&format!("{}:", self.info.drive_letter));
            let target_w = wide(&self.info.mount_dir.to_string_lossy());
            unsafe {
                let _ = DefineDosDeviceW(
                    DDD_REMOVE_DEFINITION,
                    PCWSTR(drive_dev.as_ptr()),
                    PCWSTR(target_w.as_ptr()),
                );
                if !self.conn_key.is_invalid() {
                    let _ = CfDisconnectSyncRoot(self.conn_key);
                    self.conn_key = CF_CONNECTION_KEY(0);
                }
                let _ = CfUnregisterSyncRoot(PCWSTR(target_w.as_ptr()));
                if !self.ctx_ptr.is_null() {
                    drop(Box::from_raw(self.ctx_ptr));
                    self.ctx_ptr = std::ptr::null_mut();
                }
            }

            remove_readonly_dir_all(&self.info.mount_dir);
            Ok(())
        }
    }

    impl Drop for MountedDrive {
        fn drop(&mut self) {
            let _ = self.unmount();
        }
    }

    /// Returns available uppercase Windows drive letters (preferring `'M'`, then `'Z'`..`'D'`).
    pub fn list_free_drive_letters() -> Vec<char> {
        let mask = unsafe { GetLogicalDrives() };
        let mut order: Vec<char> = Vec::with_capacity(24);
        order.push('M');
        for ch in ('D'..='Z').rev() {
            if ch != 'M' {
                order.push(ch);
            }
        }
        order
            .into_iter()
            .filter(|&ch| {
                let bit = 1u32 << ((ch as u8) - b'A');
                (mask & bit) == 0
            })
            .collect()
    }

    /// Sweeps any orphaned mount directories left behind by terminated processes.
    pub fn sweep_stale_mounts() {
        let Some(base) = mount_base_dir() else {
            return;
        };
        let my_pid = std::process::id();
        if let Ok(rd) = fs::read_dir(&base) {
            for ent in rd.flatten() {
                let name = ent.file_name();
                let Some(ns) = name.to_str() else {
                    continue;
                };
                let Some(rest) = ns.strip_prefix("mizar-") else {
                    continue;
                };
                let Some(pid_s) = rest.split('-').next() else {
                    continue;
                };
                if let Ok(pid) = pid_s.parse::<u32>() {
                    if pid != my_pid && !is_pid_alive(pid) {
                        let p = ent.path();
                        let pw = wide(&p.to_string_lossy());
                        unsafe {
                            let _ = CfUnregisterSyncRoot(PCWSTR(pw.as_ptr()));
                        }
                        remove_readonly_dir_all(&p);
                    }
                }
            }
        }
    }

    /// Mounts any `MizarArchive` (local, encrypted, MultiScope, split volumes, or remote HTTP Range)
    /// as a zero-extraction read-only Windows virtual drive (e.g. `M:\`) using Windows native `cldapi.dll`.
    /// Requires ZERO third-party drivers and ZERO administrator privileges!
    pub fn mount_archive_drive(
        archive: Arc<MizarArchive>,
        archive_label: &str,
        preferred_letter: Option<char>,
    ) -> Result<MountedDrive, MizarError> {
        if archive.header().encryption_mode.is_encrypted() && !archive.is_unlocked_public() {
            return Err(MizarError::PasswordRequired);
        }

        let free = list_free_drive_letters();
        let drive_letter = match preferred_letter.map(|c| c.to_ascii_uppercase()) {
            Some(c) if free.contains(&c) => c,
            Some(c) => {
                return Err(MizarError::InvalidInput(format!(
                    "盘符 {c}: 已被占用，请选择其他空闲盘符"
                )));
            }
            None => *free
                .first()
                .ok_or_else(|| MizarError::InvalidInput("当前没有可用的空闲 Windows 盘符".into()))?,
        };

        let base = mount_base_dir()
            .ok_or_else(|| MizarError::InvalidInput("无法定位 LOCALAPPDATA 目录".into()))?;
        fs::create_dir_all(&base)?;
        let seq = MOUNT_SEQ.fetch_add(1, Ordering::Relaxed);
        let mount_dir = base.join(format!("mizar-{}-{seq}", std::process::id()));
        if mount_dir.exists() {
            remove_readonly_dir_all(&mount_dir);
        }
        fs::create_dir_all(&mount_dir)?;
        let mount_dir = fs::canonicalize(&mount_dir)
            .map(strip_verbatim)
            .unwrap_or(mount_dir);
        let mount_dir_str = mount_dir.to_string_lossy().into_owned();
        let mount_dir_w = wide(&mount_dir_str);

        // 1. Register Cloud Filter Sync Root (unpackaged Win32, zero admin rights!)
        let provider_name = wide("Mizar Virtual Drive");
        let provider_ver = wide(env!("CARGO_PKG_VERSION"));
        let root_id_bytes = format!("mizar-mount-{}-{seq}", std::process::id()).into_bytes();
        let reg = CF_SYNC_REGISTRATION {
            StructSize: size_of::<CF_SYNC_REGISTRATION>() as u32,
            ProviderName: PCWSTR(provider_name.as_ptr()),
            ProviderVersion: PCWSTR(provider_ver.as_ptr()),
            SyncRootIdentity: root_id_bytes.as_ptr() as *const c_void,
            SyncRootIdentityLength: root_id_bytes.len() as u32,
            FileIdentity: std::ptr::null(),
            FileIdentityLength: 0,
            ProviderId: MIZAR_PROVIDER_GUID,
        };
        let policies = CF_SYNC_POLICIES {
            StructSize: size_of::<CF_SYNC_POLICIES>() as u32,
            Hydration: CF_HYDRATION_POLICY {
                Primary: CF_HYDRATION_POLICY_PARTIAL,
                Modifier: CF_HYDRATION_POLICY_MODIFIER_STREAMING_ALLOWED,
            },
            Population: CF_POPULATION_POLICY {
                Primary: CF_POPULATION_POLICY_FULL,
                Modifier: CF_POPULATION_POLICY_MODIFIER_NONE,
            },
            InSync: CF_INSYNC_POLICY_NONE,
            HardLink: CF_HARDLINK_POLICY_NONE,
            PlaceholderManagement: CF_PLACEHOLDER_MANAGEMENT_POLICY_DEFAULT,
        };

        unsafe {
            CfRegisterSyncRoot(
                PCWSTR(mount_dir_w.as_ptr()),
                &reg,
                &policies,
                CF_REGISTER_FLAG_DISABLE_ON_DEMAND_POPULATION_ON_ROOT,
            )
            .map_err(|e| {
                remove_readonly_dir_all(&mount_dir);
                MizarError::InvalidInput(format!(
                    "注册 Windows 原生虚拟文件系统失败（需 Windows 10/11 且目录位于 NTFS 磁盘）：{e}"
                ))
            })?;
        }

        // 2. Connect callback table
        let ctx_box = Box::new(MountContext {
            archive: archive.clone(),
        });
        let ctx_ptr = Box::into_raw(ctx_box);
        let callbacks = [
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_FETCH_DATA,
                Callback: Some(cf_on_fetch_data),
            },
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_NOTIFY_DELETE,
                Callback: Some(cf_on_deny_delete),
            },
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_NOTIFY_RENAME,
                Callback: Some(cf_on_deny_rename),
            },
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_NONE,
                Callback: None,
            },
        ];

        let conn_key = unsafe {
            match CfConnectSyncRoot(
                PCWSTR(mount_dir_w.as_ptr()),
                callbacks.as_ptr(),
                Some(ctx_ptr as *const c_void),
                CF_CONNECT_FLAG_NONE,
            ) {
                Ok(k) => k,
                Err(e) => {
                    let _ = CfUnregisterSyncRoot(PCWSTR(mount_dir_w.as_ptr()));
                    drop(Box::from_raw(ctx_ptr));
                    remove_readonly_dir_all(&mount_dir);
                    return Err(MizarError::InvalidInput(format!(
                        "连接虚拟盘回调失败：{e}"
                    )));
                }
            }
        };

        // 3. Populate 0-byte read-only NTFS placeholders grouped by parent directory (instant!)
        let populate_res: Result<usize, MizarError> = (|| {
            let mut by_dir: BTreeMap<String, Vec<(usize, String, u64, i64)>> = BTreeMap::new();
            for (idx, entry) in archive.files().iter().enumerate() {
                let (dir_rel, file_name) = match entry.path.rsplit_once('/') {
                    Some((d, f)) => (d.to_string(), f.to_string()),
                    None => (String::new(), entry.path.clone()),
                };
                by_dir
                    .entry(dir_rel)
                    .or_default()
                    .push((idx, file_name, entry.size, entry.mtime));
            }

            let mut created_total = 0usize;
            for (dir_rel, files) in by_dir {
                let target_dir = if dir_rel.is_empty() {
                    mount_dir.clone()
                } else {
                    let d = mount_dir.join(dir_rel.replace('/', "\\"));
                    fs::create_dir_all(&d)?;
                    d
                };
                let target_dir_w = wide(&target_dir.to_string_lossy());

                // Batch in chunks of 256 placeholders for crisp kernel throughput
                for chunk in files.chunks(256) {
                    let name_wides: Vec<Vec<u16>> = chunk.iter().map(|(_, n, _, _)| wide(n)).collect();
                    let id_bytes: Vec<[u8; 4]> = chunk
                        .iter()
                        .map(|(idx, _, _, _)| (*idx as u32).to_le_bytes())
                        .collect();
                    let mut infos: Vec<CF_PLACEHOLDER_CREATE_INFO> = chunk
                        .iter()
                        .enumerate()
                        .map(|(i, (_, _, sz, mtime))| {
                            let ft = unix_to_win_filetime(*mtime);
                            CF_PLACEHOLDER_CREATE_INFO {
                                RelativeFileName: PCWSTR(name_wides[i].as_ptr()),
                                FsMetadata: CF_FS_METADATA {
                                    BasicInfo: FILE_BASIC_INFO {
                                        CreationTime: ft,
                                        LastAccessTime: ft,
                                        LastWriteTime: ft,
                                        ChangeTime: ft,
                                        FileAttributes: FILE_ATTRIBUTE_READONLY.0,
                                    },
                                    FileSize: *sz as i64,
                                },
                                FileIdentity: id_bytes[i].as_ptr() as *const c_void,
                                FileIdentityLength: 4,
                                Flags: CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC,
                                Result: windows::core::HRESULT(0),
                                CreateUsn: 0,
                            }
                        })
                        .collect();

                    let mut processed: u32 = 0;
                    unsafe {
                        CfCreatePlaceholders(
                            PCWSTR(target_dir_w.as_ptr()),
                            &mut infos,
                            CF_CREATE_FLAG_NONE,
                            Some(&mut processed),
                        )
                        .map_err(|e| {
                            MizarError::InvalidInput(format!("创建虚拟盘占位文件失败：{e}"))
                        })?;
                    }
                    // Explicitly enforce FILE_ATTRIBUTE_READONLY on each placeholder so Windows apps
                    // and DeleteFileW treat the mounted virtual drive as strictly read-only.
                    for (_, fname, _, _) in chunk {
                        let full = target_dir.join(fname);
                        let full_w = wide(&full.to_string_lossy());
                        unsafe {
                            let _ = SetFileAttributesW(
                                PCWSTR(full_w.as_ptr()),
                                FILE_ATTRIBUTE_READONLY,
                            );
                        }
                    }
                    created_total += processed as usize;
                }
            }
            Ok(created_total)
        })();

        let file_count = match populate_res {
            Ok(c) => c,
            Err(e) => {
                unsafe {
                    let _ = CfDisconnectSyncRoot(conn_key);
                    let _ = CfUnregisterSyncRoot(PCWSTR(mount_dir_w.as_ptr()));
                    drop(Box::from_raw(ctx_ptr));
                }
                remove_readonly_dir_all(&mount_dir);
                return Err(e);
            }
        };

        // 4. Map drive letter (e.g. M:) -> sync root folder via DefineDosDeviceW (zero admin!)
        let drive_dev = wide(&format!("{drive_letter}:"));
        let map_ok = unsafe {
            DefineDosDeviceW(
                windows::Win32::Storage::FileSystem::DEFINE_DOS_DEVICE_FLAGS(0),
                PCWSTR(drive_dev.as_ptr()),
                PCWSTR(mount_dir_w.as_ptr()),
            )
        };
        if let Err(e) = map_ok {
            unsafe {
                let _ = CfDisconnectSyncRoot(conn_key);
                let _ = CfUnregisterSyncRoot(PCWSTR(mount_dir_w.as_ptr()));
                drop(Box::from_raw(ctx_ptr));
            }
            remove_readonly_dir_all(&mount_dir);
            return Err(MizarError::InvalidInput(format!(
                "映射虚拟盘符 {drive_letter}: 失败：{e}"
            )));
        }

        Ok(MountedDrive {
            info: MountInfo {
                drive_letter,
                drive_root: format!("{drive_letter}:\\"),
                mount_dir,
                file_count,
                archive_label: archive_label.to_string(),
            },
            conn_key,
            ctx_ptr,
            unmounted: false,
        })
    }

    unsafe extern "system" fn cf_on_fetch_data(
        callback_info: *const CF_CALLBACK_INFO,
        callback_params: *const CF_CALLBACK_PARAMETERS,
    ) {
        if callback_info.is_null() || callback_params.is_null() {
            return;
        }
        let info = &*callback_info;
        let fetch = (*callback_params).Anonymous.FetchData;
        let req_offset = fetch.RequiredFileOffset.max(0) as u64;
        let req_len = fetch.RequiredLength.max(0) as u64;

        let transfer_err = || {
            let op_info = CF_OPERATION_INFO {
                StructSize: size_of::<CF_OPERATION_INFO>() as u32,
                Type: CF_OPERATION_TYPE_TRANSFER_DATA,
                ConnectionKey: info.ConnectionKey,
                TransferKey: info.TransferKey,
                CorrelationVector: info.CorrelationVector,
                SyncStatus: std::ptr::null(),
                RequestKey: info.RequestKey,
            };
            let mut op_params = CF_OPERATION_PARAMETERS {
                ParamSize: (offset_of!(CF_OPERATION_PARAMETERS, Anonymous)
                    + size_of::<CF_OPERATION_PARAMETERS_0_6>())
                    as u32,
                Anonymous: CF_OPERATION_PARAMETERS_0 {
                    TransferData: CF_OPERATION_PARAMETERS_0_6 {
                        Flags: CF_OPERATION_TRANSFER_DATA_FLAG_NONE,
                        CompletionStatus: STATUS_UNSUCCESSFUL,
                        Buffer: std::ptr::null(),
                        Offset: req_offset as i64,
                        Length: req_len as i64,
                    },
                },
            };
            let _ = CfExecute(&op_info, &mut op_params);
        };

        let res = catch_unwind(AssertUnwindSafe(|| {
            if info.CallbackContext.is_null()
                || info.FileIdentity.is_null()
                || info.FileIdentityLength < 4
            {
                transfer_err();
                return;
            }
            let ctx = &*(info.CallbackContext as *const MountContext);
            let id_slice = std::slice::from_raw_parts(info.FileIdentity as *const u8, 4);
            let file_idx =
                u32::from_le_bytes([id_slice[0], id_slice[1], id_slice[2], id_slice[3]]) as usize;

            // Stream in 1 MiB 4096-aligned pieces so even multi-GB files use bounded RAM!
            // Clamp `end` to the actual archive file size so 4 KiB-rounded kernel requests finish cleanly at EOF.
            const STEP: u64 = 1024 * 1024;
            let file_size = ctx
                .archive
                .files()
                .get(file_idx)
                .map(|e| e.size)
                .unwrap_or(0);
            let mut cursor = req_offset;
            let end = req_offset.saturating_add(req_len).min(file_size);
            while cursor < end {
                let take = (end - cursor).min(STEP) as usize;
                let data = match ctx.archive.read_file_range_by_index(file_idx, cursor, take) {
                    Ok(d) => d,
                    Err(_) => {
                        transfer_err();
                        return;
                    }
                };
                if data.is_empty() && take > 0 {
                    transfer_err();
                    return;
                }
                let op_info = CF_OPERATION_INFO {
                    StructSize: size_of::<CF_OPERATION_INFO>() as u32,
                    Type: CF_OPERATION_TYPE_TRANSFER_DATA,
                    ConnectionKey: info.ConnectionKey,
                    TransferKey: info.TransferKey,
                    CorrelationVector: info.CorrelationVector,
                    SyncStatus: std::ptr::null(),
                    RequestKey: info.RequestKey,
                };
                let mut op_params = CF_OPERATION_PARAMETERS {
                    ParamSize: (offset_of!(CF_OPERATION_PARAMETERS, Anonymous)
                        + size_of::<CF_OPERATION_PARAMETERS_0_6>())
                        as u32,
                    Anonymous: CF_OPERATION_PARAMETERS_0 {
                        TransferData: CF_OPERATION_PARAMETERS_0_6 {
                            Flags: CF_OPERATION_TRANSFER_DATA_FLAG_NONE,
                            CompletionStatus: STATUS_SUCCESS,
                            Buffer: data.as_ptr() as *const c_void,
                            Offset: cursor as i64,
                            Length: data.len() as i64,
                        },
                    },
                };
                if CfExecute(&op_info, &mut op_params).is_err() {
                    return;
                }
                cursor += data.len() as u64;
            }
        }));
        if res.is_err() {
            transfer_err();
        }
    }

    unsafe extern "system" fn cf_on_deny_delete(
        callback_info: *const CF_CALLBACK_INFO,
        _callback_params: *const CF_CALLBACK_PARAMETERS,
    ) {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            if callback_info.is_null() {
                return;
            }
            let info = &*callback_info;
            let op_info = CF_OPERATION_INFO {
                StructSize: size_of::<CF_OPERATION_INFO>() as u32,
                Type: CF_OPERATION_TYPE_ACK_DELETE,
                ConnectionKey: info.ConnectionKey,
                TransferKey: info.TransferKey,
                CorrelationVector: info.CorrelationVector,
                SyncStatus: std::ptr::null(),
                RequestKey: info.RequestKey,
            };
            let mut op_params = CF_OPERATION_PARAMETERS {
                ParamSize: (offset_of!(CF_OPERATION_PARAMETERS, Anonymous)
                    + size_of::<CF_OPERATION_PARAMETERS_0_2>()) as u32,
                Anonymous: CF_OPERATION_PARAMETERS_0 {
                    AckDelete: CF_OPERATION_PARAMETERS_0_2 {
                        Flags: CF_OPERATION_ACK_DELETE_FLAG_NONE,
                        CompletionStatus: NTSTATUS(STATUS_ACCESS_DENIED.0),
                    },
                },
            };
            let _ = CfExecute(&op_info, &mut op_params);
        }));
    }

    unsafe extern "system" fn cf_on_deny_rename(
        callback_info: *const CF_CALLBACK_INFO,
        _callback_params: *const CF_CALLBACK_PARAMETERS,
    ) {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            if callback_info.is_null() {
                return;
            }
            let info = &*callback_info;
            let op_info = CF_OPERATION_INFO {
                StructSize: size_of::<CF_OPERATION_INFO>() as u32,
                Type: CF_OPERATION_TYPE_ACK_RENAME,
                ConnectionKey: info.ConnectionKey,
                TransferKey: info.TransferKey,
                CorrelationVector: info.CorrelationVector,
                SyncStatus: std::ptr::null(),
                RequestKey: info.RequestKey,
            };
            let mut op_params = CF_OPERATION_PARAMETERS {
                ParamSize: (offset_of!(CF_OPERATION_PARAMETERS, Anonymous)
                    + size_of::<CF_OPERATION_PARAMETERS_0_3>()) as u32,
                Anonymous: CF_OPERATION_PARAMETERS_0 {
                    AckRename: CF_OPERATION_PARAMETERS_0_3 {
                        Flags: CF_OPERATION_ACK_RENAME_FLAG_NONE,
                        CompletionStatus: NTSTATUS(STATUS_ACCESS_DENIED.0),
                    },
                },
            };
            let _ = CfExecute(&op_info, &mut op_params);
        }));
    }

    fn mount_base_dir() -> Option<PathBuf> {
        std::env::var_os("LOCALAPPDATA")
            .map(|b| PathBuf::from(b).join("Mizar").join("Mounts"))
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn strip_verbatim(p: PathBuf) -> PathBuf {
        let s = p.to_string_lossy();
        if let Some(rest) = s.strip_prefix("\\\\?\\") {
            PathBuf::from(rest)
        } else {
            p
        }
    }

    fn unix_to_win_filetime(unix_secs: i64) -> i64 {
        if unix_secs <= 0 {
            // Default to 2026-01-01T00:00:00Z in Windows 100ns ticks since 1601-01-01
            (1_767_225_600i64 + 11_644_473_600i64) * 10_000_000i64
        } else {
            unix_secs
                .saturating_add(11_644_473_600)
                .saturating_mul(10_000_000)
        }
    }

    fn remove_readonly_dir_all(root: &Path) {
        if !root.exists() {
            return;
        }
        for ent in walkdir::WalkDir::new(root).contents_first(true).into_iter().flatten() {
            let p = ent.path();
            let pw = wide(&p.to_string_lossy());
            unsafe {
                let _ = SetFileAttributesW(PCWSTR(pw.as_ptr()), FILE_ATTRIBUTE_NORMAL);
            }
            if ent.file_type().is_file() {
                let _ = fs::remove_file(p);
            } else {
                let _ = fs::remove_dir(p);
            }
        }
        let _ = fs::remove_dir_all(root);
    }

    fn is_pid_alive(pid: u32) -> bool {
        #[link(name = "kernel32")]
        extern "system" {
            fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> isize;
            fn GetExitCodeProcess(process: isize, exit_code: *mut u32) -> i32;
            fn CloseHandle(handle: isize) -> i32;
        }
        unsafe {
            let h = OpenProcess(0x1000, 0, pid);
            if h == 0 {
                return false;
            }
            let mut code: u32 = 0;
            let ok = GetExitCodeProcess(h, &mut code) != 0;
            let _ = CloseHandle(h);
            ok && code == 259
        }
    }
}

#[cfg(all(windows, feature = "mount"))]
pub use win_impl::{list_free_drive_letters, mount_archive_drive, sweep_stale_mounts, MountedDrive};

#[cfg(not(all(windows, feature = "mount")))]
pub struct MountedDrive {
    info: MountInfo,
}

#[cfg(not(all(windows, feature = "mount")))]
impl MountedDrive {
    pub fn info(&self) -> &MountInfo {
        &self.info
    }
    pub fn unmount(&mut self) -> Result<(), MizarError> {
        Ok(())
    }
}

#[cfg(not(all(windows, feature = "mount")))]
pub fn list_free_drive_letters() -> Vec<char> {
    Vec::new()
}

#[cfg(not(all(windows, feature = "mount")))]
pub fn sweep_stale_mounts() {}

#[cfg(not(all(windows, feature = "mount")))]
pub fn mount_archive_drive(
    _archive: Arc<MizarArchive>,
    _archive_label: &str,
    _preferred_letter: Option<char>,
) -> Result<MountedDrive, MizarError> {
    Err(MizarError::InvalidInput(
        "原生只读虚拟盘挂载目前仅支持 Windows 10/11".into(),
    ))
}
