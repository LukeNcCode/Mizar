use std::path::{Path, PathBuf};

/// Permanent COM CLSID for Mizar Explorer Preview Handler.
pub const CLSID_MIZAR_PREVIEW_STR: &str = "{A7E4C910-5B3D-4F2A-9E81-7C6D5E4F3A21}";
/// Standard 64-bit Windows Preview Handler Host surrogate AppID (`prevhost.exe`).
pub const APPID_PREVHOST_64_STR: &str = "{6d2b5079-2f0b-48dd-ab7f-97cec514d30b}";
/// Standard Windows Shell `IPreviewHandler` interface GUID.
pub const IID_IPREVIEWHANDLER_STR: &str = "{8895b1c6-b41f-4c1c-a562-0d564250836f}";
/// Legacy unified ProgID (kept for clean unregistration of older installs).
pub const PROGID_MIZAR_ARCHIVE: &str = "Mizar.Archive";
/// Per-tier ProgIDs: (extension, ProgID, Explorer display description, icon index inside mizar-gui.exe).
/// All three extensions share the main Mizar application icon (index 0) since the file extension already distinguishes format.
pub const MIZAR_TIER_TYPES: [(&str, &str, &str, u32); 3] = [
    (".mzf", "Mizar.Archive.mzf", "Mizar 快速压缩包 (.mzf)", 0),
    (".mzb", "Mizar.Archive.mzb", "Mizar 均衡压缩包 (.mzb)", 0),
    (".mzx", "Mizar.Archive.mzx", "Mizar 高压缩包 (.mzx)", 0),
];
pub const MIZAR_EXTENSIONS: [&str; 3] = [".mzf", ".mzb", ".mzx"];
pub const LEGACY_EXTENSIONS: [&str; 6] = [".zip", ".7z", ".rar", ".tar", ".gz", ".tgz"];

/// Windows Shell AQS `AppliesTo` expression for `*\shell\MizarPack`.
/// Hides "用 Mizar 压缩" when right-clicking archive files that already have
/// dedicated Mizar extract / convert context menus, while keeping it visible for
/// regular files (including extensionless files) and folders.
pub fn pack_menu_applies_to_aqs() -> String {
    MIZAR_EXTENSIONS
        .iter()
        .chain(LEGACY_EXTENSIONS.iter())
        .map(|ext| format!("NOT System.FileExtension:=\"{ext}\""))
        .collect::<Vec<_>>()
        .join(" AND ")
}

#[cfg(windows)]
pub mod win {
    use super::*;
    use windows::core::{GUID, PCWSTR};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegOpenKeyExW,
        RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE,
        KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ,
    };
    use windows::Win32::UI::Shell::{SHChangeNotify, SHCNE_ASSOCCHANGED, SHCNF_IDLIST};

    pub const CLSID_MIZAR_PREVIEW: GUID = GUID::from_u128(0xa7e4c910_5b3d_4f2a_9e81_7c6d5e4f3a21);

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn set_hkcu_sz(subkey: &str, value_name: Option<&str>, data: &str) -> Result<(), String> {
        let sub_w = to_wide(subkey);
        let mut hkey = HKEY::default();
        let err = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(sub_w.as_ptr()),
                0,
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                None,
                &mut hkey,
                None,
            )
        };
        if err.0 != 0 {
            return Err(format!("RegCreateKeyExW('{subkey}') failed: error {}", err.0));
        }

        let name_w = value_name.map(to_wide);
        let name_ptr = match &name_w {
            Some(v) => PCWSTR(v.as_ptr()),
            None => PCWSTR::null(),
        };
        let data_w = to_wide(data);
        let data_bytes = unsafe {
            std::slice::from_raw_parts(data_w.as_ptr() as *const u8, data_w.len() * 2)
        };

        let set_err = unsafe { RegSetValueExW(hkey, name_ptr, 0, REG_SZ, Some(data_bytes)) };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        if set_err.0 != 0 {
            return Err(format!(
                "RegSetValueExW('{subkey}') failed: error {}",
                set_err.0
            ));
        }
        Ok(())
    }

    fn delete_hkcu_tree(subkey: &str) {
        let sub_w = to_wide(subkey);
        unsafe {
            let _ = RegDeleteTreeW(HKEY_CURRENT_USER, PCWSTR(sub_w.as_ptr()));
        }
    }

    fn delete_hkcu_value(subkey: &str, value_name: &str) {
        let sub_w = to_wide(subkey);
        let val_w = to_wide(value_name);
        let mut hkey = HKEY::default();
        let err = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(sub_w.as_ptr()),
                0,
                KEY_SET_VALUE,
                &mut hkey,
            )
        };
        if err.0 == 0 {
            unsafe {
                let _ = RegDeleteValueW(hkey, PCWSTR(val_w.as_ptr()));
                let _ = RegCloseKey(hkey);
            }
        }
    }

    fn query_hkcu_sz(subkey: &str, value_name: Option<&str>) -> Option<String> {
        let sub_w = to_wide(subkey);
        let mut hkey = HKEY::default();
        let err = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(sub_w.as_ptr()),
                0,
                KEY_READ,
                &mut hkey,
            )
        };
        if err.0 != 0 {
            return None;
        }
        let name_w = value_name.map(to_wide);
        let name_ptr = match &name_w {
            Some(v) => PCWSTR(v.as_ptr()),
            None => PCWSTR::null(),
        };
        let mut buf = vec![0u16; 1024];
        let mut byte_len = (buf.len() * 2) as u32;
        let qerr = unsafe {
            RegQueryValueExW(
                hkey,
                name_ptr,
                None,
                None,
                Some(buf.as_mut_ptr() as *mut u8),
                Some(&mut byte_len),
            )
        };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        if qerr.0 != 0 || byte_len < 2 {
            return None;
        }
        let u16_len = (byte_len as usize) / 2;
        let slice = &buf[..u16_len];
        let trimmed = match slice.iter().position(|&c| c == 0) {
            Some(pos) => &slice[..pos],
            None => slice,
        };
        Some(String::from_utf16_lossy(trimmed))
    }

    fn shadow_copy_dir() -> Option<PathBuf> {
        std::env::var_os("LOCALAPPDATA").map(|base| PathBuf::from(base).join("Mizar").join("shell"))
    }

    /// Stages a content-hashed shadow copy of `mizar_preview.dll` in `%LOCALAPPDATA%\Mizar\shell\`
    /// so upgrading or rebuilding NEVER requires killing `prevhost.exe` (keeping all open Explorer
    /// windows connected without blanking their Preview Pane!), while sweeping unlocked old copies.
    fn stage_shadow_dll(src_dll: &Path) -> Result<String, String> {
        let abs_src = std::fs::canonicalize(src_dll).unwrap_or_else(|_| src_dll.to_path_buf());
        let src_str = strip_verbatim_prefix(&abs_src);
        if !Path::new(&src_str).exists() {
            return Err(format!("预览组件 DLL 不存在：{src_str}"));
        }

        let Some(dir) = shadow_copy_dir() else {
            return Ok(src_str);
        };
        let bytes = std::fs::read(&src_str)
            .map_err(|e| format!("读取预览组件 DLL 失败：{e}"))?;
        let hash = blake3::hash(&bytes);
        let hex = hash.to_hex();
        let short_tag = &hex[..12];

        if std::fs::create_dir_all(&dir).is_err() {
            return Ok(src_str);
        }
        let target_name = format!("mizar_preview_{short_tag}.dll");
        let staged = dir.join(&target_name);
        if !staged.exists() {
            let tmp = dir.join(format!("mizar_preview_{short_tag}.{}.tmp", std::process::id()));
            if std::fs::write(&tmp, &bytes).is_ok() {
                if std::fs::rename(&tmp, &staged).is_err() {
                    let _ = std::fs::remove_file(&tmp);
                    if !staged.exists() {
                        return Ok(src_str);
                    }
                }
            } else {
                return Ok(src_str);
            }
        }

        // Best-effort cleanup of older unlocked shadow copies
        cleanup_shadow_dlls(Some(&target_name));

        let abs_staged = std::fs::canonicalize(&staged).unwrap_or(staged);
        Ok(strip_verbatim_prefix(&abs_staged))
    }

    fn cleanup_shadow_dlls(keep_file_name: Option<&str>) {
        let Some(dir) = shadow_copy_dir() else {
            return;
        };
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for ent in entries.flatten() {
                let name = ent.file_name();
                let name_str = name.to_string_lossy();
                if name_str.starts_with("mizar_preview_")
                    && (name_str.ends_with(".dll") || name_str.ends_with(".tmp"))
                    && keep_file_name.map(|k| k != name_str.as_ref()).unwrap_or(true)
                {
                    let _ = std::fs::remove_file(ent.path());
                }
            }
        }
    }

    /// Registers the Mizar Explorer Preview Pane COM handler for the current user (`HKCU`, zero admin rights needed).
    /// Uses a content-hashed shadow copy of `mizar_preview.dll` for zero-kill hot-swapping across all open Explorer windows.
    /// Also optionally associates `.mzf/.mzb/.mzx` open command & cascading context menu with sibling `mizar-gui.exe`.
    pub fn register_current_user(dll_path: &Path, gui_exe_path: Option<&Path>) -> Result<(), String> {
        let dll_str = stage_shadow_dll(dll_path)?;

        // 1. Register CLSID under HKCU\Software\Classes\CLSID\{...}
        let clsid_key = format!("Software\\Classes\\CLSID\\{CLSID_MIZAR_PREVIEW_STR}");
        set_hkcu_sz(&clsid_key, None, "Mizar Archive Preview Handler")?;
        set_hkcu_sz(&clsid_key, Some("DisplayName"), "Mizar Archive Preview Handler")?;
        set_hkcu_sz(&clsid_key, Some("AppID"), APPID_PREVHOST_64_STR)?;

        let inproc_key = format!("{clsid_key}\\InprocServer32");
        set_hkcu_sz(&inproc_key, None, &dll_str)?;
        set_hkcu_sz(&inproc_key, Some("ThreadingModel"), "Apartment")?;

        // 2. Register in Windows Explorer's PreviewHandlers allowlist
        set_hkcu_sz(
            "Software\\Microsoft\\Windows\\CurrentVersion\\PreviewHandlers",
            Some(CLSID_MIZAR_PREVIEW_STR),
            "Mizar Archive Preview Handler",
        )?;

        // 3. Register per-tier ProgIDs + unified Mizar app icon (index 0) + ShellEx preview handler for `.mzf`, `.mzb`, `.mzx`
        let gui_str_opt = gui_exe_path.and_then(|gui| {
            let abs_gui = std::fs::canonicalize(gui).unwrap_or_else(|_| gui.to_path_buf());
            let s = strip_verbatim_prefix(&abs_gui);
            if Path::new(&s).exists() {
                Some(s)
            } else {
                None
            }
        });

        for &(ext, prog_id, friendly_desc, icon_idx) in &MIZAR_TIER_TYPES {
            let prog_key = format!("Software\\Classes\\{prog_id}");
            set_hkcu_sz(&prog_key, None, friendly_desc)?;
            let prog_shellex = format!("{prog_key}\\ShellEx\\{IID_IPREVIEWHANDLER_STR}");
            set_hkcu_sz(&prog_shellex, None, CLSID_MIZAR_PREVIEW_STR)?;

            if let Some(ref gui_str) = gui_str_opt {
                set_hkcu_sz(
                    &format!("{prog_key}\\DefaultIcon"),
                    None,
                    &format!("\"{gui_str}\",{icon_idx}"),
                )?;
                set_hkcu_sz(
                    &format!("{prog_key}\\shell\\open\\command"),
                    None,
                    &format!("\"{gui_str}\" \"%1\""),
                )?;
            }

            let ext_key = format!("Software\\Classes\\{ext}");
            set_hkcu_sz(&ext_key, None, prog_id)?;
            let ext_shellex = format!("{ext_key}\\ShellEx\\{IID_IPREVIEWHANDLER_STR}");
            set_hkcu_sz(&ext_shellex, None, CLSID_MIZAR_PREVIEW_STR)?;
        }

        // 4. Register cascading right-click Context Menu for files, folders, Mizar archives & legacy archives (HKCU, zero admin!)
        if let Some(ref gui_str) = gui_str_opt {
            register_context_menus(gui_str)?;
        }

        // Notify Windows Explorer to refresh associations immediately
        unsafe {
            SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, None, None);
        }
        Ok(())
    }

    fn register_submenu(
        base_key: &str,
        title: &str,
        icon: &str,
        applies_to: Option<&str>,
        items: &[(&str, &str, &str)],
    ) -> Result<(), String> {
        delete_hkcu_tree(base_key);
        set_hkcu_sz(base_key, Some("MUIVerb"), title)?;
        set_hkcu_sz(base_key, Some("Icon"), icon)?;
        set_hkcu_sz(base_key, Some("SubCommands"), "")?;
        if let Some(filter) = applies_to {
            set_hkcu_sz(base_key, Some("AppliesTo"), filter)?;
        }
        for (id, label, cmd) in items {
            let item_key = format!("{base_key}\\shell\\{id}");
            set_hkcu_sz(&item_key, Some("MUIVerb"), label)?;
            set_hkcu_sz(&item_key, Some("Icon"), icon)?;
            set_hkcu_sz(&format!("{item_key}\\command"), None, cmd)?;
        }
        Ok(())
    }

    fn register_context_menus(gui_str: &str) -> Result<(), String> {
        let icon = format!("\"{gui_str}\",0");
        let pack_to = format!("\"{gui_str}\" --pack-to \"%1\"");
        let pack_fast = format!("\"{gui_str}\" --quick-pack fast \"%1\"");
        let pack_bal = format!("\"{gui_str}\" --quick-pack balanced \"%1\"");
        let pack_ext = format!("\"{gui_str}\" --quick-pack extreme \"%1\"");
        let pack_zip = format!("\"{gui_str}\" --quick-pack-legacy zip \"%1\"");
        let pack_7z = format!("\"{gui_str}\" --quick-pack-legacy 7z \"%1\"");
        let pack_tgz = format!("\"{gui_str}\" --quick-pack-legacy targz \"%1\"");
        let pack_dlg = format!("\"{gui_str}\" --pack-dialog \"%1\"");
        let pack_items = [
            ("00_pack_to", "压缩到...", pack_to.as_str()),
            ("01_fast", "压缩为 .mzf（最快）", pack_fast.as_str()),
            ("02_balanced", "压缩为 .mzb（均衡）", pack_bal.as_str()),
            ("03_extreme", "压缩为 .mzx（最小体积）", pack_ext.as_str()),
            ("04_zip", "压缩为 .zip", pack_zip.as_str()),
            ("05_7z", "压缩为 .7z", pack_7z.as_str()),
            ("06_targz", "压缩为 .tar.gz", pack_tgz.as_str()),
            ("07_dialog", "高级压缩选项（加密 / 分卷 / 多钥匙）...", pack_dlg.as_str()),
        ];

        let pack_applies_to = pack_menu_applies_to_aqs();
        register_submenu(
            "Software\\Classes\\*\\shell\\MizarPack",
            "用 Mizar 压缩",
            &icon,
            Some(&pack_applies_to),
            &pack_items,
        )?;
        register_submenu(
            "Software\\Classes\\Directory\\shell\\MizarPack",
            "用 Mizar 压缩",
            &icon,
            None,
            &pack_items,
        )?;

        let ext_here = format!("\"{gui_str}\" --quick-extract-here \"%1\"");
        let ext_dir = format!("\"{gui_str}\" --quick-extract-folder \"%1\"");
        let ext_to = format!("\"{gui_str}\" --extract-to \"%1\"");
        let conv_to = format!("\"{gui_str}\" --convert-to \"%1\"");
        let open_gui = format!("\"{gui_str}\" \"%1\"");
        let extract_items = [
            ("01_here", "解压到当前文件夹", ext_here.as_str()),
            ("02_folder", "解压到同名文件夹", ext_dir.as_str()),
            ("03_extract_to", "解压到...", ext_to.as_str()),
            ("04_convert_to", "转换格式...", conv_to.as_str()),
            ("05_open", "用 Mizar 打开", open_gui.as_str()),
        ];
        for &(_, prog_id, _, _) in &MIZAR_TIER_TYPES {
            register_submenu(
                &format!("Software\\Classes\\{prog_id}\\shell\\MizarExtract"),
                "Mizar 解压 / 转换",
                &icon,
                None,
                &extract_items,
            )?;
        }

        let conv_mzb = format!("\"{gui_str}\" --quick-convert balanced \"%1\"");
        let conv_mzx = format!("\"{gui_str}\" --quick-convert extreme \"%1\"");
        let legacy_items = [
            ("01_here", "解压到当前文件夹", ext_here.as_str()),
            ("02_folder", "解压到同名文件夹", ext_dir.as_str()),
            ("03_extract_to", "解压到...", ext_to.as_str()),
            ("04_convert_to", "转换格式...", conv_to.as_str()),
            ("05_to_mzb", "转为 .mzb（均衡）", conv_mzb.as_str()),
            ("06_to_mzx", "转为 .mzx（最小体积）", conv_mzx.as_str()),
            ("07_open", "用 Mizar 打开", open_gui.as_str()),
        ];
        for ext in LEGACY_EXTENSIONS {
            register_submenu(
                &format!("Software\\Classes\\SystemFileAssociations\\{ext}\\shell\\MizarLegacy"),
                "Mizar 解压 / 转换",
                &icon,
                None,
                &legacy_items,
            )?;
        }
        Ok(())
    }

    /// Cleanly removes all per-user (`HKCU`) Preview Pane & right-click Context Menu registrations for Mizar.
    pub fn unregister_current_user() -> Result<(), String> {
        delete_hkcu_value(
            "Software\\Microsoft\\Windows\\CurrentVersion\\PreviewHandlers",
            CLSID_MIZAR_PREVIEW_STR,
        );
        delete_hkcu_tree(&format!(
            "Software\\Classes\\CLSID\\{CLSID_MIZAR_PREVIEW_STR}"
        ));
        for &(ext, prog_id, _, _) in &MIZAR_TIER_TYPES {
            let ext_key = format!("Software\\Classes\\{ext}");
            delete_hkcu_tree(&format!("{ext_key}\\ShellEx\\{IID_IPREVIEWHANDLER_STR}"));
            let cur = query_hkcu_sz(&ext_key, None);
            if matches!(cur.as_deref(), Some(p) if p == prog_id || p == PROGID_MIZAR_ARCHIVE) {
                delete_hkcu_tree(&ext_key);
            }
            delete_hkcu_tree(&format!("Software\\Classes\\{prog_id}"));
        }
        delete_hkcu_tree(&format!("Software\\Classes\\{PROGID_MIZAR_ARCHIVE}"));
        delete_hkcu_tree("Software\\Classes\\*\\shell\\MizarPack");
        delete_hkcu_tree("Software\\Classes\\Directory\\shell\\MizarPack");
        for ext in LEGACY_EXTENSIONS {
            delete_hkcu_tree(&format!(
                "Software\\Classes\\SystemFileAssociations\\{ext}\\shell\\MizarLegacy"
            ));
        }
        cleanup_shadow_dlls(None);

        unsafe {
            SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, None, None);
        }
        Ok(())
    }

    /// Returns the currently registered DLL path if the Preview Pane handler is registered in HKCU.
    pub fn registered_dll_path() -> Option<PathBuf> {
        let inproc = format!("Software\\Classes\\CLSID\\{CLSID_MIZAR_PREVIEW_STR}\\InprocServer32");
        let path_str = query_hkcu_sz(&inproc, None)?;
        let allowed = query_hkcu_sz(
            "Software\\Microsoft\\Windows\\CurrentVersion\\PreviewHandlers",
            Some(CLSID_MIZAR_PREVIEW_STR),
        );
        if allowed.is_some() {
            Some(PathBuf::from(path_str))
        } else {
            None
        }
    }

    fn strip_verbatim_prefix(p: &Path) -> String {
        let s = p.to_string_lossy();
        if let Some(stripped) = s.strip_prefix("\\\\?\\") {
            stripped.to_string()
        } else {
            s.into_owned()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_menu_applies_to_excludes_all_archive_extensions() {
        let aqs = pack_menu_applies_to_aqs();
        for ext in MIZAR_EXTENSIONS.iter().chain(LEGACY_EXTENSIONS.iter()) {
            let clause = format!("NOT System.FileExtension:=\"{ext}\"");
            assert!(aqs.contains(&clause), "missing AQS clause for {ext}: {aqs}");
        }
    }

    #[test]
    fn archive_file_types_reuse_main_app_icon() {
        for &(ext, _, _, icon_idx) in &MIZAR_TIER_TYPES {
            assert_eq!(icon_idx, 0, "{ext} should reuse main app icon index 0");
        }
    }
}
