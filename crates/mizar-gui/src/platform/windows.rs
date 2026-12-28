use std::path::{Path, PathBuf};

use tauri::WebviewWindow;
use zeroize::Zeroizing;

use crate::i18n_backend::UiLang;
use crate::window_state::ShellMenuPrefs;

use super::{PlatformCapabilities, PlatformIntegration, ShellToggleOutcome};

pub struct Platform;

impl PlatformIntegration for Platform {
    fn capabilities(&self) -> PlatformCapabilities {
        PlatformCapabilities::new("windows")
            .with_shell_integration(true)
            .with_virtual_mount(true)
            .with_drag_out(true)
            .with_secret_storage(true)
    }

    fn config_dir(&self) -> Option<PathBuf> {
        std::env::var_os("APPDATA")
            .filter(|v| !v.is_empty())
            .map(|p| PathBuf::from(p).join("Mizar"))
    }

    /// Applies explicit Windows 10/11 DWM titlebar colors so OS dark/accent settings
    /// never bleed into Mizar's light/dark caption bar.
    fn apply_titlebar_theme(&self, window: &WebviewWindow, dark: bool) {
        use windows::Win32::Foundation::HWND;
        use windows::Win32::Graphics::Dwm::{
            DwmSetWindowAttribute, DWMWINDOWATTRIBUTE, DWMWA_CAPTION_COLOR, DWMWA_TEXT_COLOR,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
        };
        use windows::Win32::UI::WindowsAndMessaging::{
            SetWindowPos, SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER,
        };

        if let Ok(raw_hwnd) = window.hwnd() {
            let hwnd = HWND(raw_hwnd.0);
            let dark_val: i32 = if dark { 1 } else { 0 };
            // COLORREF is 0x00BBGGRR
            let caption_color: u32 = if dark { 0x00202020 } else { 0x00FFFFFF };
            let text_color: u32 = if dark { 0x00F3F3F3 } else { 0x001A1A1A };
            unsafe {
                // DWMWA_USE_IMMERSIVE_DARK_MODE (20) + legacy Win10 1903 attribute (19) fallback
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_USE_IMMERSIVE_DARK_MODE,
                    &dark_val as *const i32 as *const _,
                    std::mem::size_of::<i32>() as u32,
                );
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    DWMWINDOWATTRIBUTE(19),
                    &dark_val as *const i32 as *const _,
                    std::mem::size_of::<i32>() as u32,
                );
                // Windows 11 explicit caption & title text color so OS Dark/Accent never bleeds in
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_CAPTION_COLOR,
                    &caption_color as *const u32 as *const _,
                    std::mem::size_of::<u32>() as u32,
                );
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_TEXT_COLOR,
                    &text_color as *const u32 as *const _,
                    std::mem::size_of::<u32>() as u32,
                );
                let _ = SetWindowPos(
                    hwnd,
                    None,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
                );
            }
        }
    }

    fn system_prefers_dark(&self) -> bool {
        use std::ffi::c_void;
        #[link(name = "advapi32")]
        extern "system" {
            fn RegGetValueW(
                hkey: isize,
                lp_sub_key: *const u16,
                lp_value: *const u16,
                dw_flags: u32,
                pdw_type: *mut u32,
                pv_data: *mut c_void,
                pcb_data: *mut u32,
            ) -> i32;
        }
        const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
        const RRF_RT_REG_DWORD: u32 = 0x0000_0010;
        let sub: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize\0"
            .encode_utf16()
            .collect();
        let val: Vec<u16> = "AppsUseLightTheme\0".encode_utf16().collect();
        let mut dword: u32 = 1;
        let mut size: u32 = std::mem::size_of::<u32>() as u32;
        let rc = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                sub.as_ptr(),
                val.as_ptr(),
                RRF_RT_REG_DWORD,
                std::ptr::null_mut(),
                &mut dword as *mut u32 as *mut c_void,
                &mut size,
            )
        };
        rc == 0 && dword == 0
    }

    fn protect_secret_bytes(&self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        win_dpapi::protect(plaintext)
    }

    fn unprotect_secret_bytes(&self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        win_dpapi::unprotect(blob)
    }

    fn apply_mark_of_the_web(&self, path: &Path) {
        // Tag ephemeral preview files with ZoneId=3 (Internet) so Office Protected View & SmartScreen engage.
        let mut ads = path.as_os_str().to_os_string();
        ads.push(":Zone.Identifier");
        let _ = std::fs::write(PathBuf::from(ads), "[ZoneTransfer]\r\nZoneId=3\r\n");
    }

    fn open_with_os_default(&self, path: &Path, lang: UiLang) -> Result<(), String> {
        use std::ffi::c_void;
        use std::os::windows::ffi::OsStrExt;

        #[link(name = "ole32")]
        extern "system" {
            fn CoInitializeEx(pv_reserved: *mut c_void, dw_co_init: u32) -> i32;
            fn CoUninitialize();
        }
        #[link(name = "shell32")]
        extern "system" {
            fn ShellExecuteW(
                hwnd: isize,
                lp_operation: *const u16,
                lp_file: *const u16,
                lp_parameters: *const u16,
                lp_directory: *const u16,
                n_show_cmd: i32,
            ) -> isize;
        }
        const COINIT_APARTMENTTHREADED: u32 = 0x2;
        const COINIT_DISABLE_OLE1DDE: u32 = 0x4;

        let com_hr = unsafe {
            CoInitializeEx(
                std::ptr::null_mut(),
                COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE,
            )
        };
        let should_uninit = com_hr == 0 || com_hr == 1;

        let op: Vec<u16> = "open\0".encode_utf16().collect();
        let file_w: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let rc = unsafe {
            ShellExecuteW(
                0,
                op.as_ptr(),
                file_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
            )
        };
        if should_uninit {
            unsafe { CoUninitialize() };
        }
        if rc > 32 {
            Ok(())
        } else {
            Err(lang
                .tr(
                    &format!("系统未找到该文件类型的默认关联软件（错误码 {rc}）"),
                    &format!("系統未找到該檔案類型的預設關聯軟體（錯誤碼 {rc}）"),
                    &format!(
                        "No default application is associated with this file type (error {rc})"
                    ),
                    &format!("このファイル形式の既定アプリが見つかりません (エラー {rc})"),
                )
                .to_string())
        }
    }

    fn is_process_alive(&self, pid: u32) -> bool {
        #[link(name = "kernel32")]
        extern "system" {
            fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> isize;
            fn GetExitCodeProcess(process: isize, exit_code: *mut u32) -> i32;
            fn CloseHandle(handle: isize) -> i32;
        }
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        const STILL_ACTIVE: u32 = 259;
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h == 0 {
                return false;
            }
            let mut code: u32 = 0;
            let ok = GetExitCodeProcess(h, &mut code) != 0;
            let _ = CloseHandle(h);
            ok && code == STILL_ACTIVE
        }
    }

    fn schedule_delete_on_reboot(&self, path: &Path) {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "kernel32")]
        extern "system" {
            fn MoveFileExW(
                lp_existing_file_name: *const u16,
                lp_new_file_name: *const u16,
                dw_flags: u32,
            ) -> i32;
        }
        const MOVEFILE_DELAY_UNTIL_REBOOT: u32 = 0x4;
        let file_w: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            let _ = MoveFileExW(file_w.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT);
        }
    }

    fn is_shell_integration_enabled(&self) -> bool {
        mizar_preview::register::win::is_shell_integration_registered()
    }

    fn apply_shell_integration(
        &self,
        enabled: bool,
        prefs: &ShellMenuPrefs,
        lang: UiLang,
    ) -> Result<ShellToggleOutcome, String> {
        use mizar_preview::register::win::{
            register_current_user_with_config, unregister_current_user,
        };
        use mizar_preview::register::{ContextMenuConfig, ShellMenuLang};

        if !enabled {
            unregister_current_user()?;
            return Ok(ShellToggleOutcome {
                enabled: false,
                message: lang
                    .tr(
                        "已关闭 Windows 资源管理器预览窗格与右键菜单集成",
                        "已關閉 Windows 檔案總管預覽窗格與右鍵選單整合",
                        "Disabled Windows Explorer Preview Pane and context menu integration",
                        "エクスプローラーのプレビューと右クリックメニューを無効にしました",
                    )
                    .to_string(),
            });
        }

        let menu_lang = match lang {
            UiLang::ZhCn => ShellMenuLang::ZhCn,
            UiLang::ZhTw => ShellMenuLang::ZhTw,
            UiLang::En => ShellMenuLang::En,
            UiLang::Ja => ShellMenuLang::Ja,
        };
        let cfg = ContextMenuConfig {
            lang: menu_lang,
            enable_preview_pane: prefs.enable_preview_pane,
            enable_pack_menu: prefs.enable_pack_menu,
            hide_pack_on_archive: prefs.hide_pack_on_archive,
            enable_extract_menu: prefs.enable_extract_menu,
            pack_to: prefs.pack_to,
            pack_fast: prefs.pack_fast,
            pack_balanced: prefs.pack_balanced,
            pack_extreme: prefs.pack_extreme,
            pack_zip: prefs.pack_zip,
            pack_7z: prefs.pack_7z,
            pack_targz: prefs.pack_targz,
            pack_dialog: prefs.pack_dialog,
            extract_smart: prefs.extract_smart,
            extract_here: prefs.extract_here,
            extract_folder: prefs.extract_folder,
            extract_to: prefs.extract_to,
            convert_to: prefs.convert_to,
            convert_mzb: prefs.convert_mzb,
            convert_mzx: prefs.convert_mzx,
            open_gui: prefs.open_gui,
        };
        let exe = std::env::current_exe().unwrap_or_default();
        let dir = exe.parent().unwrap_or_else(|| Path::new("."));
        let dll = dir.join("mizar_preview.dll");
        register_current_user_with_config(&dll, Some(&exe), &cfg)?;
        Ok(ShellToggleOutcome {
            enabled: true,
            message: lang
                .tr(
                    "已应用系统集成与自定义右键菜单设置",
                    "已套用系統整合與自訂右鍵選單設定",
                    "Applied Explorer integration and context menu settings",
                    "シェル統合と右クリックメニュー設定を適用しました",
                )
                .to_string(),
        })
    }

    fn start_native_file_drag(
        &self,
        _window: &WebviewWindow,
        parent_dir: &Path,
        child_paths: &[PathBuf],
        done_tx: std::sync::mpsc::Sender<Result<bool, String>>,
    ) {
        let _ = done_tx.send(win_drag::start_shell_drag(parent_dir, child_paths));
    }
}

mod win_dpapi {
    use std::ffi::c_void;
    use zeroize::{Zeroize, Zeroizing};

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x01;
    const ENTROPY: &[u8] = b"Mizar.PasswordVault.v1";

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    struct LocalBlobGuard {
        ptr: *mut u8,
        len: usize,
        zeroize_on_drop: bool,
    }

    impl Drop for LocalBlobGuard {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                unsafe {
                    if self.zeroize_on_drop && self.len > 0 {
                        let slice = std::slice::from_raw_parts_mut(self.ptr, self.len);
                        slice.zeroize();
                    }
                    let _ = LocalFree(self.ptr as *mut c_void);
                }
            }
        }
    }

    pub fn protect(plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let cb_in = u32::try_from(plaintext.len())
            .map_err(|_| "DPAPI payload exceeds u32 length".to_string())?;
        let mut input = Zeroizing::new(plaintext.to_vec());
        let mut entropy = ENTROPY.to_vec();
        let in_blob = DataBlob {
            cb_data: cb_in,
            pb_data: input.as_mut_ptr(),
        };
        let ent_blob = DataBlob {
            cb_data: entropy.len() as u32,
            pb_data: entropy.as_mut_ptr(),
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: std::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                std::ptr::null(),
                &ent_blob,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        let _guard = LocalBlobGuard {
            ptr: out_blob.pb_data,
            len: out_blob.cb_data as usize,
            zeroize_on_drop: false,
        };
        if ok == 0 || out_blob.pb_data.is_null() {
            return Err("Windows DPAPI CryptProtectData failed".to_string());
        }
        let bytes = unsafe {
            std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize).to_vec()
        };
        Ok(bytes)
    }

    pub fn unprotect(blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        let cb_in = u32::try_from(blob.len())
            .map_err(|_| "DPAPI blob exceeds u32 length".to_string())?;
        let mut input = blob.to_vec();
        let mut entropy = ENTROPY.to_vec();
        let in_blob = DataBlob {
            cb_data: cb_in,
            pb_data: input.as_mut_ptr(),
        };
        let ent_blob = DataBlob {
            cb_data: entropy.len() as u32,
            pb_data: entropy.as_mut_ptr(),
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: std::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                std::ptr::null_mut(),
                &ent_blob,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        let _guard = LocalBlobGuard {
            ptr: out_blob.pb_data,
            len: out_blob.cb_data as usize,
            zeroize_on_drop: true,
        };
        if ok == 0 || out_blob.pb_data.is_null() {
            return Err("Windows DPAPI CryptUnprotectData failed".to_string());
        }
        let bytes = unsafe {
            Zeroizing::new(
                std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize).to_vec(),
            )
        };
        Ok(bytes)
    }
}

mod win_drag {
    use std::path::{Path, PathBuf};
    use windows::core::{implement, Result as WinResult, HRESULT, PCWSTR};
    use windows::Win32::Foundation::{
        DRAGDROP_S_CANCEL, DRAGDROP_S_DROP, DRAGDROP_S_USEDEFAULTCURSORS,
    };
    use windows::Win32::System::Com::{CoTaskMemFree, IDataObject};
    use windows::Win32::System::Ole::{
        DoDragDrop, IDropSource, IDropSource_Impl, OleInitialize, OleUninitialize, DROPEFFECT,
        DROPEFFECT_COPY,
    };
    use windows::Win32::System::SystemServices::{MK_LBUTTON, MODIFIERKEYS_FLAGS};
    use windows::Win32::UI::Shell::Common::ITEMIDLIST;
    use windows::Win32::UI::Shell::{ILFindChild, SHCreateDataObject, SHParseDisplayName};

    #[link(name = "user32")]
    extern "system" {
        fn GetAsyncKeyState(vkey: i32) -> i16;
    }
    const VK_LBUTTON: i32 = 0x01;

    #[implement(IDropSource)]
    struct SimpleDropSource;

    impl IDropSource_Impl for SimpleDropSource_Impl {
        fn QueryContinueDrag(
            &self,
            fescapepressed: windows::Win32::Foundation::BOOL,
            grfkeystate: MODIFIERKEYS_FLAGS,
        ) -> HRESULT {
            if fescapepressed.as_bool() {
                return DRAGDROP_S_CANCEL;
            }
            if (grfkeystate.0 & MK_LBUTTON.0) == 0 {
                return DRAGDROP_S_DROP;
            }
            HRESULT(0) // S_OK
        }

        fn GiveFeedback(&self, _dweffect: DROPEFFECT) -> HRESULT {
            DRAGDROP_S_USEDEFAULTCURSORS
        }
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn strip_verbatim(p: &Path) -> String {
        let abs = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        let s = abs.to_string_lossy();
        if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
            format!(r"\\{unc}")
        } else {
            s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
        }
    }

    /// Starts a native Windows Shell OLE drag-and-drop operation for one or more extracted
    /// direct child files/folders beneath `parent_dir`, allowing users to drop them directly
    /// onto Desktop, File Explorer, or other desktop apps. Must be invoked on the UI thread.
    pub fn start_shell_drag(parent_dir: &Path, child_paths: &[PathBuf]) -> Result<bool, String> {
        if child_paths.is_empty() {
            return Err("No staged files to drag".to_string());
        }
        // If the user already released the left mouse button while waiting for archive extraction,
        // abort cleanly instead of auto-dropping onto whichever window sits under the cursor.
        if (unsafe { GetAsyncKeyState(VK_LBUTTON) } as u16 & 0x8000) == 0 {
            return Ok(false);
        }
        let parent_norm = strip_verbatim(parent_dir);
        let parent_norm_lower = parent_norm.trim_end_matches('\\').to_ascii_lowercase();
        unsafe {
            let init_hr = OleInitialize(None);
            let did_ole_init = init_hr.is_ok();

            struct PidlGuard(*mut ITEMIDLIST);
            impl Drop for PidlGuard {
                fn drop(&mut self) {
                    if !self.0.is_null() {
                        unsafe { CoTaskMemFree(Some(self.0 as *const _)) };
                    }
                }
            }

            let run = (|| -> WinResult<bool> {
                let parent_w = to_wide(&parent_norm);
                let mut parent_pidl: *mut ITEMIDLIST = std::ptr::null_mut();
                SHParseDisplayName(PCWSTR(parent_w.as_ptr()), None, &mut parent_pidl, 0, None)?;
                let _parent_guard = PidlGuard(parent_pidl);

                let mut full_child_guards: Vec<PidlGuard> = Vec::with_capacity(child_paths.len());
                let mut rel_ptrs: Vec<*const ITEMIDLIST> = Vec::with_capacity(child_paths.len());

                for cp in child_paths {
                    // Enforce SHCreateDataObject single-level PCUITEMID_CHILD contract
                    let Some(cp_parent) = cp.parent() else {
                        continue;
                    };
                    let cp_parent_lower = strip_verbatim(cp_parent)
                        .trim_end_matches('\\')
                        .to_ascii_lowercase();
                    if cp_parent_lower != parent_norm_lower {
                        continue;
                    }
                    let cp_w = to_wide(&strip_verbatim(cp));
                    let mut full_pidl: *mut ITEMIDLIST = std::ptr::null_mut();
                    SHParseDisplayName(PCWSTR(cp_w.as_ptr()), None, &mut full_pidl, 0, None)?;
                    let rel = ILFindChild(parent_pidl, full_pidl);
                    if rel.is_null() {
                        let _drop_full = PidlGuard(full_pidl);
                        continue;
                    }
                    rel_ptrs.push(rel as *const ITEMIDLIST);
                    full_child_guards.push(PidlGuard(full_pidl));
                }

                if rel_ptrs.is_empty() {
                    return Ok(false);
                }

                let data_obj: IDataObject =
                    SHCreateDataObject(Some(parent_pidl as *const _), Some(&rel_ptrs), None)?;
                let drop_source: IDropSource = SimpleDropSource.into();
                let mut effect = DROPEFFECT(0);
                let hr = DoDragDrop(&data_obj, &drop_source, DROPEFFECT_COPY, &mut effect);
                Ok(hr == DRAGDROP_S_DROP && effect.0 != 0)
            })();

            if did_ole_init {
                OleUninitialize();
            }

            run.map_err(|e| format!("Windows OLE drag-out failed: {e}"))
        }
    }
}
