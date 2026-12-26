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
pub const LEGACY_EXTENSIONS: [&str; 26] = [
    ".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".xz", ".txz", ".zst", ".tzst", ".001",
    ".apk", ".apks", ".aab", ".jar", ".war", ".ear", ".ipa", ".epub", ".cbz", ".cbr", ".xpi",
    ".crx", ".whl", ".nupkg", ".vsix",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ShellMenuLang {
    #[default]
    ZhCn,
    ZhTw,
    En,
    Ja,
}

impl ShellMenuLang {
    fn tr(self, zh_cn: &'static str, zh_tw: &'static str, en: &'static str, ja: &'static str) -> &'static str {
        match self {
            Self::ZhCn => zh_cn,
            Self::ZhTw => zh_tw,
            Self::En => en,
            Self::Ja => ja,
        }
    }
}

/// User-customizable Windows Explorer shell integration & right-click context menu configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextMenuConfig {
    pub lang: ShellMenuLang,
    pub enable_preview_pane: bool,
    pub enable_pack_menu: bool,
    /// When true, applies Windows Shell AQS `AppliesTo` filter so archive files
    /// (`.mzf/.mzb/.mzx/.zip/.7z/.rar/.tar/.gz/.tgz`) do not show the "Compress with Mizar" menu.
    pub hide_pack_on_archive: bool,
    pub enable_extract_menu: bool,

    // Pack submenu items
    pub pack_to: bool,
    pub pack_fast: bool,
    pub pack_balanced: bool,
    pub pack_extreme: bool,
    pub pack_zip: bool,
    pub pack_7z: bool,
    pub pack_targz: bool,
    pub pack_dialog: bool,

    // Extract / convert submenu items
    pub extract_smart: bool,
    pub extract_here: bool,
    pub extract_folder: bool,
    pub extract_to: bool,
    pub convert_to: bool,
    pub convert_mzb: bool,
    pub convert_mzx: bool,
    pub open_gui: bool,
}

impl Default for ContextMenuConfig {
    fn default() -> Self {
        Self {
            lang: ShellMenuLang::ZhCn,
            enable_preview_pane: true,
            enable_pack_menu: true,
            hide_pack_on_archive: true,
            enable_extract_menu: true,
            pack_to: true,
            pack_fast: true,
            pack_balanced: true,
            pack_extreme: true,
            pack_zip: true,
            pack_7z: true,
            pack_targz: true,
            pack_dialog: true,
            extract_smart: true,
            extract_here: true,
            extract_folder: true,
            extract_to: true,
            convert_to: true,
            convert_mzb: true,
            convert_mzx: true,
            open_gui: true,
        }
    }
}

impl ContextMenuConfig {
    pub fn has_any_pack_item(&self) -> bool {
        self.enable_pack_menu
            && (self.pack_to
                || self.pack_fast
                || self.pack_balanced
                || self.pack_extreme
                || self.pack_zip
                || self.pack_7z
                || self.pack_targz
                || self.pack_dialog)
    }

    pub fn has_any_mizar_extract_item(&self) -> bool {
        self.enable_extract_menu
            && (self.extract_smart
                || self.extract_here
                || self.extract_folder
                || self.extract_to
                || self.convert_to
                || self.open_gui)
    }

    pub fn has_any_legacy_extract_item(&self) -> bool {
        self.enable_extract_menu
            && (self.extract_smart
                || self.extract_here
                || self.extract_folder
                || self.extract_to
                || self.convert_to
                || self.convert_mzb
                || self.convert_mzx
                || self.open_gui)
    }
}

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
        RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegGetValueW,
        RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE, KEY_WRITE,
        REG_OPTION_NON_VOLATILE, REG_SZ, RRF_RT_REG_SZ,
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
        let name_w = value_name.map(to_wide);
        let name_ptr = match &name_w {
            Some(v) => PCWSTR(v.as_ptr()),
            None => PCWSTR::null(),
        };
        let mut byte_len: u32 = 0;
        let probe = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                PCWSTR(sub_w.as_ptr()),
                name_ptr,
                RRF_RT_REG_SZ,
                None,
                None,
                Some(&mut byte_len),
            )
        };
        if probe.0 != 0 || byte_len < 2 || byte_len > 65_536 {
            return None;
        }
        let mut buf = vec![0u16; (byte_len as usize).div_ceil(2)];
        let mut out_len = (buf.len() * 2) as u32;
        let qerr = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                PCWSTR(sub_w.as_ptr()),
                name_ptr,
                RRF_RT_REG_SZ,
                None,
                Some(buf.as_mut_ptr() as *mut std::ffi::c_void),
                Some(&mut out_len),
            )
        };
        if qerr.0 != 0 || out_len < 2 {
            return None;
        }
        let u16_len = (out_len as usize) / 2;
        let slice = &buf[..u16_len.min(buf.len())];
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

    /// Registers Mizar Explorer integration for the current user (`HKCU`, zero admin rights needed)
    /// using the default context menu configuration.
    pub fn register_current_user(dll_path: &Path, gui_exe_path: Option<&Path>) -> Result<(), String> {
        register_current_user_with_config(dll_path, gui_exe_path, &ContextMenuConfig::default())
    }

    /// Registers Mizar Explorer Preview Pane, file associations, and customized right-click context
    /// menus for the current user (`HKCU`, zero admin rights needed).
    pub fn register_current_user_with_config(
        dll_path: &Path,
        gui_exe_path: Option<&Path>,
        cfg: &ContextMenuConfig,
    ) -> Result<(), String> {
        // 1 & 2. Preview Handler COM registration (only when enable_preview_pane is enabled)
        let clsid_key = format!("Software\\Classes\\CLSID\\{CLSID_MIZAR_PREVIEW_STR}");
        if cfg.enable_preview_pane {
            let dll_str = stage_shadow_dll(dll_path)?;

            set_hkcu_sz(&clsid_key, None, "Mizar Archive Preview Handler")?;
            set_hkcu_sz(&clsid_key, Some("DisplayName"), "Mizar Archive Preview Handler")?;
            set_hkcu_sz(&clsid_key, Some("AppID"), APPID_PREVHOST_64_STR)?;

            let inproc_key = format!("{clsid_key}\\InprocServer32");
            set_hkcu_sz(&inproc_key, None, &dll_str)?;
            set_hkcu_sz(&inproc_key, Some("ThreadingModel"), "Apartment")?;

            set_hkcu_sz(
                "Software\\Microsoft\\Windows\\CurrentVersion\\PreviewHandlers",
                Some(CLSID_MIZAR_PREVIEW_STR),
                "Mizar Archive Preview Handler",
            )?;
        } else {
            delete_hkcu_value(
                "Software\\Microsoft\\Windows\\CurrentVersion\\PreviewHandlers",
                CLSID_MIZAR_PREVIEW_STR,
            );
            delete_hkcu_tree(&clsid_key);
            cleanup_shadow_dlls(None);
        }
        delete_hkcu_tree(&format!("Software\\Classes\\{PROGID_MIZAR_ARCHIVE}"));

        // 3. Register per-tier ProgIDs + unified Mizar app icon (index 0) + optional ShellEx preview handler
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
            if cfg.enable_preview_pane {
                set_hkcu_sz(&prog_shellex, None, CLSID_MIZAR_PREVIEW_STR)?;
            } else {
                delete_hkcu_tree(&prog_shellex);
            }

            if let Some(ref gui_str) = gui_str_opt {
                set_hkcu_sz(
                    &format!("{prog_key}\\DefaultIcon"),
                    None,
                    &format!("\"{gui_str}\",{icon_idx}"),
                )?;
                set_hkcu_sz(
                    &format!("{prog_key}\\shell\\open\\command"),
                    None,
                    &format!("\"{gui_str}\" --open \"%1\""),
                )?;
            }

            let ext_key = format!("Software\\Classes\\{ext}");
            set_hkcu_sz(&ext_key, None, prog_id)?;
            let ext_shellex = format!("{ext_key}\\ShellEx\\{IID_IPREVIEWHANDLER_STR}");
            if cfg.enable_preview_pane {
                set_hkcu_sz(&ext_shellex, None, CLSID_MIZAR_PREVIEW_STR)?;
            } else {
                delete_hkcu_tree(&ext_shellex);
            }
        }

        // 4. Register customized cascading right-click Context Menu (HKCU, zero admin!)
        if let Some(ref gui_str) = gui_str_opt {
            register_context_menus(gui_str, cfg)?;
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
        if items.is_empty() {
            return Ok(());
        }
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

    fn register_context_menus(gui_str: &str, cfg: &ContextMenuConfig) -> Result<(), String> {
        let lang = cfg.lang;
        let icon = format!("\"{gui_str}\",0");
        let pack_to = format!("\"{gui_str}\" --pack-to \"%1\"");
        let pack_fast = format!("\"{gui_str}\" --quick-pack fast \"%1\"");
        let pack_bal = format!("\"{gui_str}\" --quick-pack balanced \"%1\"");
        let pack_ext = format!("\"{gui_str}\" --quick-pack extreme \"%1\"");
        let pack_zip = format!("\"{gui_str}\" --quick-pack-legacy zip \"%1\"");
        let pack_7z = format!("\"{gui_str}\" --quick-pack-legacy 7z \"%1\"");
        let pack_tgz = format!("\"{gui_str}\" --quick-pack-legacy targz \"%1\"");
        let pack_dlg = format!("\"{gui_str}\" --pack-dialog \"%1\"");

        let mut pack_items: Vec<(&str, &str, &str)> = Vec::new();
        if cfg.enable_pack_menu {
            if cfg.pack_to {
                pack_items.push((
                    "00_pack_to",
                    lang.tr("压缩到...", "壓縮至...", "Compress To...", "保存先を指定して圧縮..."),
                    pack_to.as_str(),
                ));
            }
            if cfg.pack_fast {
                pack_items.push((
                    "01_fast",
                    lang.tr(
                        "压缩为 .mzf（最快）",
                        "壓縮為 .mzf（最快）",
                        "Compress to .mzf (Fastest)",
                        ".mzf に圧縮（最速）",
                    ),
                    pack_fast.as_str(),
                ));
            }
            if cfg.pack_balanced {
                pack_items.push((
                    "02_balanced",
                    lang.tr(
                        "压缩为 .mzb（均衡）",
                        "壓縮為 .mzb（均衡）",
                        "Compress to .mzb (Balanced)",
                        ".mzb に圧縮（標準）",
                    ),
                    pack_bal.as_str(),
                ));
            }
            if cfg.pack_extreme {
                pack_items.push((
                    "03_extreme",
                    lang.tr(
                        "压缩为 .mzx（最小体积）",
                        "壓縮為 .mzx（最小體積）",
                        "Compress to .mzx (Smallest)",
                        ".mzx に圧縮（最小サイズ）",
                    ),
                    pack_ext.as_str(),
                ));
            }
            if cfg.pack_zip {
                pack_items.push((
                    "04_zip",
                    lang.tr("压缩为 .zip", "壓縮為 .zip", "Compress to .zip", ".zip に圧縮"),
                    pack_zip.as_str(),
                ));
            }
            if cfg.pack_7z {
                pack_items.push((
                    "05_7z",
                    lang.tr("压缩为 .7z", "壓縮為 .7z", "Compress to .7z", ".7z に圧縮"),
                    pack_7z.as_str(),
                ));
            }
            if cfg.pack_targz {
                pack_items.push((
                    "06_targz",
                    lang.tr("压缩为 .tar.gz", "壓縮為 .tar.gz", "Compress to .tar.gz", ".tar.gz に圧縮"),
                    pack_tgz.as_str(),
                ));
            }
            if cfg.pack_dialog {
                pack_items.push((
                    "07_dialog",
                    lang.tr(
                        "高级压缩选项（加密 / 分卷 / 多钥匙）...",
                        "進階壓縮選項（加密 / 分卷 / 多金鑰）...",
                        "Advanced Compress (Encrypt / Split / Keys)...",
                        "詳細オプションで圧縮（暗号化 / 分割 / キー）...",
                    ),
                    pack_dlg.as_str(),
                ));
            }
        }

        let pack_title = lang.tr("用 Mizar 压缩", "用 Mizar 壓縮", "Compress with Mizar", "Mizar で圧縮");
        let pack_applies_to = if cfg.hide_pack_on_archive {
            Some(pack_menu_applies_to_aqs())
        } else {
            None
        };
        register_submenu(
            "Software\\Classes\\*\\shell\\MizarPack",
            pack_title,
            &icon,
            pack_applies_to.as_deref(),
            &pack_items,
        )?;
        register_submenu(
            "Software\\Classes\\Directory\\shell\\MizarPack",
            pack_title,
            &icon,
            None,
            &pack_items,
        )?;

        let ext_smart = format!("\"{gui_str}\" --quick-extract-smart \"%1\"");
        let ext_here = format!("\"{gui_str}\" --quick-extract-here \"%1\"");
        let ext_dir = format!("\"{gui_str}\" --quick-extract-folder \"%1\"");
        let ext_to = format!("\"{gui_str}\" --extract-to \"%1\"");
        let conv_to = format!("\"{gui_str}\" --convert-to \"%1\"");
        let open_gui = format!("\"{gui_str}\" --open \"%1\"");

        let mut extract_items: Vec<(&str, &str, &str)> = Vec::new();
        if cfg.enable_extract_menu {
            if cfg.extract_smart {
                extract_items.push((
                    "00_smart",
                    lang.tr("智能解压", "智慧解壓", "Smart Extract", "スマート展開"),
                    ext_smart.as_str(),
                ));
            }
            if cfg.extract_here {
                extract_items.push((
                    "01_here",
                    lang.tr("解压到当前文件夹", "解壓至目前資料夾", "Extract Here", "ここに展開"),
                    ext_here.as_str(),
                ));
            }
            if cfg.extract_folder {
                extract_items.push((
                    "02_folder",
                    lang.tr("解压到同名文件夹", "解壓至同名資料夾", "Extract to Subfolder", "同名フォルダへ展開"),
                    ext_dir.as_str(),
                ));
            }
            if cfg.extract_to {
                extract_items.push((
                    "03_extract_to",
                    lang.tr("解压到...", "解壓至...", "Extract To...", "展開先を指定..."),
                    ext_to.as_str(),
                ));
            }
            if cfg.convert_to {
                extract_items.push((
                    "04_convert_to",
                    lang.tr("转换格式...", "轉換格式...", "Convert Format...", "形式を変換..."),
                    conv_to.as_str(),
                ));
            }
            if cfg.open_gui {
                extract_items.push((
                    "05_open",
                    lang.tr("用 Mizar 打开", "用 Mizar 開啟", "Open with Mizar", "Mizar で開く"),
                    open_gui.as_str(),
                ));
            }
        }
        let extract_title = lang.tr("Mizar 解压 / 转换", "Mizar 解壓 / 轉換", "Mizar Extract / Convert", "Mizar 展開 / 変換");
        for &(_, prog_id, _, _) in &MIZAR_TIER_TYPES {
            register_submenu(
                &format!("Software\\Classes\\{prog_id}\\shell\\MizarExtract"),
                extract_title,
                &icon,
                None,
                &extract_items,
            )?;
        }

        let conv_mzb = format!("\"{gui_str}\" --quick-convert balanced \"%1\"");
        let conv_mzx = format!("\"{gui_str}\" --quick-convert extreme \"%1\"");
        let mut legacy_items: Vec<(&str, &str, &str)> = Vec::new();
        if cfg.enable_extract_menu {
            if cfg.extract_smart {
                legacy_items.push((
                    "00_smart",
                    lang.tr("智能解压", "智慧解壓", "Smart Extract", "スマート展開"),
                    ext_smart.as_str(),
                ));
            }
            if cfg.extract_here {
                legacy_items.push((
                    "01_here",
                    lang.tr("解压到当前文件夹", "解壓至目前資料夾", "Extract Here", "ここに展開"),
                    ext_here.as_str(),
                ));
            }
            if cfg.extract_folder {
                legacy_items.push((
                    "02_folder",
                    lang.tr("解压到同名文件夹", "解壓至同名資料夾", "Extract to Subfolder", "同名フォルダへ展開"),
                    ext_dir.as_str(),
                ));
            }
            if cfg.extract_to {
                legacy_items.push((
                    "03_extract_to",
                    lang.tr("解压到...", "解壓至...", "Extract To...", "展開先を指定..."),
                    ext_to.as_str(),
                ));
            }
            if cfg.convert_to {
                legacy_items.push((
                    "04_convert_to",
                    lang.tr("转换格式...", "轉換格式...", "Convert Format...", "形式を変換..."),
                    conv_to.as_str(),
                ));
            }
            if cfg.convert_mzb {
                legacy_items.push((
                    "05_to_mzb",
                    lang.tr("转为 .mzb（均衡）", "轉為 .mzb（均衡）", "Convert to .mzb (Balanced)", ".mzb へ変換（標準）"),
                    conv_mzb.as_str(),
                ));
            }
            if cfg.convert_mzx {
                legacy_items.push((
                    "06_to_mzx",
                    lang.tr("转为 .mzx（最小体积）", "轉為 .mzx（最小體積）", "Convert to .mzx (Smallest)", ".mzx へ変換（最小サイズ）"),
                    conv_mzx.as_str(),
                ));
            }
            if cfg.open_gui {
                legacy_items.push((
                    "07_open",
                    lang.tr("用 Mizar 打开", "用 Mizar 開啟", "Open with Mizar", "Mizar で開く"),
                    open_gui.as_str(),
                ));
            }
        }
        for ext in LEGACY_EXTENSIONS {
            register_submenu(
                &format!("Software\\Classes\\SystemFileAssociations\\{ext}\\shell\\MizarLegacy"),
                extract_title,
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

    /// Returns true if either the Preview Handler OR any Mizar Explorer context menu is registered in HKCU.
    pub fn is_shell_integration_registered() -> bool {
        if registered_dll_path().map(|p| p.exists()).unwrap_or(false) {
            return true;
        }
        if query_hkcu_sz("Software\\Classes\\*\\shell\\MizarPack", Some("MUIVerb")).is_some()
            || query_hkcu_sz("Software\\Classes\\Directory\\shell\\MizarPack", Some("MUIVerb"))
                .is_some()
        {
            return true;
        }
        for &(_, prog_id, _, _) in &MIZAR_TIER_TYPES {
            if query_hkcu_sz(
                &format!("Software\\Classes\\{prog_id}\\shell\\MizarExtract"),
                Some("MUIVerb"),
            )
            .is_some()
            {
                return true;
            }
        }
        for ext in LEGACY_EXTENSIONS {
            if query_hkcu_sz(
                &format!("Software\\Classes\\SystemFileAssociations\\{ext}\\shell\\MizarLegacy"),
                Some("MUIVerb"),
            )
            .is_some()
            {
                return true;
            }
        }
        false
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
        if let Some(unc) = s.strip_prefix("\\\\?\\UNC\\") {
            format!("\\\\{unc}")
        } else if let Some(stripped) = s.strip_prefix("\\\\?\\") {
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

    #[test]
    fn context_menu_config_defaults_and_empty_checks() {
        let mut cfg = ContextMenuConfig::default();
        assert!(cfg.enable_preview_pane);
        assert!(cfg.hide_pack_on_archive);
        assert!(cfg.has_any_pack_item());
        assert!(cfg.has_any_mizar_extract_item());
        assert!(cfg.has_any_legacy_extract_item());

        cfg.enable_pack_menu = false;
        assert!(!cfg.has_any_pack_item());
        cfg.enable_extract_menu = false;
        assert!(!cfg.has_any_mizar_extract_item());
        assert!(!cfg.has_any_legacy_extract_item());
    }
}
