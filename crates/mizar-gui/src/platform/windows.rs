use std::path::{Path, PathBuf};

use tauri::WebviewWindow;

use crate::i18n_backend::UiLang;

use super::{PlatformCapabilities, PlatformIntegration, ShellToggleOutcome};

pub struct Platform;

impl PlatformIntegration for Platform {
    fn capabilities(&self) -> PlatformCapabilities {
        PlatformCapabilities::new("windows")
            .with_shell_integration(true)
            .with_virtual_mount(true)
            .with_drag_out(true)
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
        mizar_preview::register::win::registered_dll_path()
            .map(|p| p.exists())
            .unwrap_or(false)
    }

    fn toggle_shell_integration(&self, lang: UiLang) -> Result<ShellToggleOutcome, String> {
        use mizar_preview::register::win::{register_current_user, unregister_current_user};
        if self.is_shell_integration_enabled() {
            unregister_current_user()?;
            Ok(ShellToggleOutcome {
                enabled: false,
                message: lang
                    .tr(
                        "已关闭 Windows 资源管理器预览窗格与右键菜单集成",
                        "已關閉 Windows 檔案總管預覽窗格與右鍵選單整合",
                        "Disabled Windows Explorer Preview Pane and context menu integration",
                        "エクスプローラーのプレビューと右クリックメニューを無効にしました",
                    )
                    .to_string(),
            })
        } else {
            let exe = std::env::current_exe().unwrap_or_default();
            let dir = exe.parent().unwrap_or_else(|| Path::new("."));
            let dll = dir.join("mizar_preview.dll");
            register_current_user(&dll, Some(&exe))?;
            Ok(ShellToggleOutcome {
                enabled: true,
                message: lang
                    .tr(
                        "已开启系统集成（资源管理器右侧预览窗格 + 右键菜单 + 文件图标）",
                        "已開啟系統整合（檔案總管右側預覽窗格 + 右鍵選單 + 檔案圖示）",
                        "Enabled Windows Explorer Preview Pane, context menu, and file icons",
                        "エクスプローラーのプレビュー、右クリックメニュー、アイコンを有効にしました",
                    )
                    .to_string(),
            })
        }
    }

    fn start_native_file_drag(
        &self,
        parent_dir: &Path,
        child_paths: &[PathBuf],
    ) -> Result<bool, String> {
        win_drag::start_shell_drag(parent_dir, child_paths)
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
    use windows::Win32::UI::Shell::{ILFindLastID, SHCreateDataObject, SHParseDisplayName};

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
        s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
    }

    /// Starts a native Windows Shell OLE drag-and-drop operation for one or more extracted
    /// files/folders sharing `parent_dir`, allowing users to drop them directly onto Desktop,
    /// File Explorer, or other desktop apps. Must be invoked on the UI thread.
    pub fn start_shell_drag(parent_dir: &Path, child_paths: &[PathBuf]) -> Result<bool, String> {
        if child_paths.is_empty() {
            return Err("No staged files to drag".to_string());
        }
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
                let parent_w = to_wide(&strip_verbatim(parent_dir));
                let mut parent_pidl: *mut ITEMIDLIST = std::ptr::null_mut();
                SHParseDisplayName(PCWSTR(parent_w.as_ptr()), None, &mut parent_pidl, 0, None)?;
                let _parent_guard = PidlGuard(parent_pidl);

                let mut full_child_guards: Vec<PidlGuard> = Vec::with_capacity(child_paths.len());
                let mut rel_ptrs: Vec<*const ITEMIDLIST> = Vec::with_capacity(child_paths.len());

                for cp in child_paths {
                    let cp_w = to_wide(&strip_verbatim(cp));
                    let mut full_pidl: *mut ITEMIDLIST = std::ptr::null_mut();
                    SHParseDisplayName(PCWSTR(cp_w.as_ptr()), None, &mut full_pidl, 0, None)?;
                    let last = ILFindLastID(full_pidl);
                    rel_ptrs.push(last as *const ITEMIDLIST);
                    full_child_guards.push(PidlGuard(full_pidl));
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
