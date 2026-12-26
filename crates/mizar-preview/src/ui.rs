use std::cell::{Cell, RefCell};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::sync::Once;

use mizar_core::{
    detect_rich_doc, is_image_file, is_native_office_or_pdf, ArchiveReader, MizarArchive,
    MizarError, RichDocKind, SearchHit, SearchOptions,
};
use mizar_format::Codec;
use zeroize::Zeroizing;
use windows::core::{PCSTR, PCWSTR, PWSTR};
use windows::Win32::Foundation::{COLORREF, FILETIME, HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, CreateFontW, CreateSolidBrush, DeleteObject, EndPaint, FillRect, GetDC,
    GetDeviceCaps, InvalidateRect, ReleaseDC, SetBkColor, SetBrushOrgEx, SetStretchBltMode,
    SetTextColor, StretchDIBits, UpdateWindow, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
    CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET, DEFAULT_PITCH, DEFAULT_QUALITY, DIB_RGB_COLORS,
    FF_DONTCARE, FW_NORMAL, HALFTONE, HBRUSH, HDC, HFONT, LOGPIXELSY, OUT_DEFAULT_PRECIS,
    PAINTSTRUCT, SRCCOPY,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
};
use windows::Win32::UI::Controls::{
    InitCommonControlsEx, CDDS_ITEMPREPAINT, CDDS_PREPAINT, CDRF_DODEFAULT, CDRF_NOTIFYITEMDRAW,
    EM_SETCUEBANNER, ICC_LISTVIEW_CLASSES, ICC_STANDARD_CLASSES, INITCOMMONCONTROLSEX, LVCFMT_LEFT,
    LVCFMT_RIGHT, LVCF_FMT, LVCF_TEXT, LVCF_WIDTH, LVCOLUMNW, LVIF_TEXT, LVITEMW,
    LVM_DELETEALLITEMS, LVM_DELETECOLUMN, LVM_GETNEXTITEM, LVM_INSERTCOLUMNW, LVM_INSERTITEMW,
    LVM_SETBKCOLOR, LVM_SETCOLUMNWIDTH, LVM_SETEXTENDEDLISTVIEWSTYLE, LVM_SETITEMCOUNT,
    LVM_SETITEMTEXTW, LVM_SETTEXTBKCOLOR, LVM_SETTEXTCOLOR, LVNI_SELECTED, LVN_ITEMCHANGED,
    LVS_EX_DOUBLEBUFFER, LVS_EX_FULLROWSELECT, LVS_REPORT, LVS_SHOWSELALWAYS, LVS_SINGLESEL,
    NMCUSTOMDRAW, NMHDR, NMITEMACTIVATE, NMLISTVIEW, NM_CUSTOMDRAW, NM_DBLCLK, NM_RETURN,
    WC_LISTVIEWW,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{SetFocus, VK_RETURN};
use windows::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, GetClientRect, GetParent, GetWindowLongPtrW,
    GetWindowTextLengthW, GetWindowTextW, MoveWindow, PostMessageW, RegisterClassW, SendMessageW,
    SetWindowLongPtrW, SetWindowPos, SetWindowTextW, ShowWindow, BM_GETCHECK, BS_AUTOCHECKBOX,
    BS_PUSHBUTTON, CS_HREDRAW, CS_VREDRAW, ES_AUTOHSCROLL, ES_AUTOVSCROLL, ES_MULTILINE,
    ES_PASSWORD, ES_READONLY, GWLP_USERDATA, HMENU, SWP_NOACTIVATE, SWP_NOZORDER, SW_HIDE,
    SW_SHOW, WINDOW_STYLE, WM_APP, WM_CHAR, WM_COMMAND, WM_CTLCOLOREDIT, WM_CTLCOLORSTATIC,
    WM_ERASEBKGND, WM_KEYDOWN, WM_NCDESTROY, WM_NOTIFY, WM_PAINT, WM_SETFONT,
    WM_SETREDRAW, WM_SIZE, WNDCLASSW, WS_BORDER, WS_CHILD, WS_CLIPCHILDREN, WS_CLIPSIBLINGS,
    WS_HSCROLL, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};

const HOST_CLASS_NAME: &str = "MizarExplorerPreviewHostV3";
const WM_APP_AUTO_PREVIEW: u32 = WM_APP + 1;

const IDC_PW_EDIT: isize = 103;
const IDC_PW_BTN: isize = 104;
const IDC_SEARCH_EDIT: isize = 105;
const IDC_REGEX_CHK: isize = 106;
const IDC_SEARCH_BTN: isize = 107;
const IDC_CLEAR_BTN: isize = 108;
const IDC_STATUS_LABEL: isize = 109;
const IDC_LISTVIEW: isize = 110;
const IDC_PREVIEW_EDIT: isize = 111;

const EM_LINESCROLL: u32 = 0x00B6;

#[derive(Clone, Copy, PartialEq, Eq)]
enum PreviewLang {
    ZhCn,
    ZhTw,
    En,
    Ja,
}

impl PreviewLang {
    fn detect() -> Self {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            let p = PathBuf::from(appdata).join("Mizar").join("window_state.json");
            if let Ok(raw) = std::fs::read_to_string(p) {
                if let Some(pos) = raw.find("\"lang\"") {
                    let rest = &raw[pos + 6..];
                    if let Some(colon) = rest.find(':') {
                        let after = rest[colon + 1..].trim_start();
                        if let Some(stripped) = after.strip_prefix('"') {
                            if let Some(end) = stripped.find('"') {
                                let code = stripped[..end].to_ascii_lowercase();
                                if code.starts_with("zh-tw")
                                    || code.starts_with("zh-hk")
                                    || code.starts_with("zh-mo")
                                    || code.starts_with("zh-hant")
                                {
                                    return Self::ZhTw;
                                } else if code.starts_with("zh") {
                                    return Self::ZhCn;
                                } else if code.starts_with("ja") {
                                    return Self::Ja;
                                } else if !code.is_empty() {
                                    return Self::En;
                                }
                            }
                        }
                    }
                }
            }
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn GetUserDefaultUILanguage() -> u16;
        }
        let lang_id = unsafe { GetUserDefaultUILanguage() };
        let primary = lang_id & 0x03ff;
        let sub = (lang_id >> 10) & 0x3f;
        match primary {
            0x04 => {
                if matches!(sub, 0x01 | 0x03 | 0x05) {
                    Self::ZhTw
                } else {
                    Self::ZhCn
                }
            }
            0x11 => Self::Ja,
            _ => Self::En,
        }
    }

    fn tr<'a>(self, zh_cn: &'a str, zh_tw: &'a str, en: &'a str, ja: &'a str) -> &'a str {
        match self {
            Self::ZhCn => zh_cn,
            Self::ZhTw => zh_tw,
            Self::En => en,
            Self::Ja => ja,
        }
    }
}

#[derive(Clone, Copy)]
struct ThemeColors {
    dark: bool,
    bg_host: u32,
    bg_surface: u32,
    bg_preview: u32,
    text_main: u32,
    text_muted: u32,
    text_error: u32,
}

impl ThemeColors {
    fn detect() -> Self {
        if is_windows_dark_mode() {
            Self {
                dark: true,
                bg_host: 0x00202020,    // #202020 (Win11 Dark Explorer pane)
                bg_surface: 0x002B2B2B, // #2B2B2B
                bg_preview: 0x001A1A1A, // #1A1A1A
                text_main: 0x00EAEAEA,  // #EAEAEA
                text_muted: 0x00A8A8A8, // #A8A8A8
                text_error: 0x007A7AFF, // #FF7A7A (BGR)
            }
        } else {
            Self {
                dark: false,
                bg_host: 0x00FFFFFF,
                bg_surface: 0x00FFFFFF,
                bg_preview: 0x00FAFAFA,
                text_main: 0x001F1F1F,
                text_muted: 0x00666666,
                text_error: 0x002B2BC4, // #C42B2B (BGR)
            }
        }
    }
}

fn is_windows_dark_mode() -> bool {
    let sub = to_wide("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize");
    let val = to_wide("AppsUseLightTheme");
    let mut hkey = HKEY::default();
    let err = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(sub.as_ptr()), 0, KEY_READ, &mut hkey) };
    if err.0 != 0 {
        return false;
    }
    let mut dword: u32 = 1;
    let mut sz: u32 = 4;
    let q = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(val.as_ptr()),
            None,
            None,
            Some(&mut dword as *mut u32 as *mut u8),
            Some(&mut sz),
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    q.0 == 0 && dword == 0
}

unsafe fn call_set_window_theme(hwnd: HWND, sub_app: &str, sub_id: Option<&str>) {
    if hwnd.0.is_null() {
        return;
    }
    static SET_THEME_FN: std::sync::OnceLock<
        Option<unsafe extern "system" fn(HWND, PCWSTR, PCWSTR) -> i32>,
    > = std::sync::OnceLock::new();
    let f = *SET_THEME_FN.get_or_init(|| {
        let dll = to_wide("uxtheme.dll");
        let hmod = LoadLibraryW(PCWSTR(dll.as_ptr())).ok()?;
        let proc = GetProcAddress(hmod, PCSTR(b"SetWindowTheme\0".as_ptr()))?;
        Some(std::mem::transmute::<
            _,
            unsafe extern "system" fn(HWND, PCWSTR, PCWSTR) -> i32,
        >(proc))
    });
    if let Some(set_theme) = f {
        let app_w = to_wide(sub_app);
        let id_w = sub_id.map(to_wide);
        let id_ptr = match &id_w {
            Some(v) => PCWSTR(v.as_ptr()),
            None => PCWSTR::null(),
        };
        let _ = set_theme(hwnd, PCWSTR(app_w.as_ptr()), id_ptr);
    }
}

unsafe fn apply_theme_name(hwnd: HWND, name: &str, dark: bool) {
    if !dark {
        return;
    }
    call_set_window_theme(hwnd, name, None);
}

static REGISTER_CLASS_ONCE: Once = Once::new();

#[derive(Clone)]
pub enum ArchiveSource {
    File(PathBuf),
    Reader(Arc<dyn ArchiveReader>),
}

impl ArchiveSource {
    fn open(&self, password: Option<&str>) -> Result<MizarArchive, MizarError> {
        match self {
            ArchiveSource::File(p) => MizarArchive::open(p, password),
            ArchiveSource::Reader(r) => MizarArchive::open_reader(r.clone(), password),
        }
    }
}

struct DecodedPreviewImage {
    bgra: Vec<u8>,
    width: i32,
    height: i32,
}

/// Ref-counted host state stored via `Rc::into_raw` in `GWLP_USERDATA` until `WM_NCDESTROY`.
/// Holding a stack-local `Rc<PreviewHostData>` in every Win32 callback prevents COM STA
/// re-entrancy (`IStream::Read` -> `IPreviewHandler::Unload` -> `WM_NCDESTROY`) from freeing
/// `PreviewHostData` while an outer callback frame still borrows `state`.
struct PreviewHostData {
    hwnd_pw_edit: HWND,
    hwnd_search_edit: HWND,
    hwnd_status: HWND,
    hwnd_preview: HWND,
    font_ui: HFONT,
    font_mono: HFONT,
    theme: ThemeColors,
    brush_host: HBRUSH,
    brush_surface: HBRUSH,
    brush_preview: HBRUSH,
    status_is_error: Arc<AtomicBool>,
    destroyed: Rc<Cell<bool>>,
    state: RefCell<PreviewUiState>,
}

impl Drop for PreviewHostData {
    fn drop(&mut self) {
        unsafe {
            let _ = DeleteObject(self.font_ui);
            let _ = DeleteObject(self.font_mono);
            let _ = DeleteObject(self.brush_host);
            let _ = DeleteObject(self.brush_surface);
            let _ = DeleteObject(self.brush_preview);
        }
    }
}

unsafe fn clone_host_rc(hwnd: HWND) -> Option<Rc<PreviewHostData>> {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const PreviewHostData;
    if ptr.is_null() {
        return None;
    }
    Rc::increment_strong_count(ptr);
    Some(Rc::from_raw(ptr))
}

struct PreviewUiState {
    source: ArchiveSource,
    archive: Option<MizarArchive>,
    needs_password: bool,
    showing_search: bool,
    show_preview_box: bool,
    status_is_error: Arc<AtomicBool>,
    destroyed: Rc<Cell<bool>>,
    displayed_files: Vec<String>,
    search_hits: Vec<SearchHit>,
    preview_image: Option<DecodedPreviewImage>,
    image_rect: RECT,

    hwnd_host: HWND,
    hwnd_pw_edit: HWND,
    hwnd_pw_btn: HWND,
    hwnd_search_edit: HWND,
    hwnd_regex_chk: HWND,
    hwnd_search_btn: HWND,
    hwnd_clear_btn: HWND,
    hwnd_status: HWND,
    hwnd_list: HWND,
    hwnd_preview: HWND,

    lang: PreviewLang,
    theme: ThemeColors,
    brush_preview: HBRUSH,
    dpi_scale: f32,
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn set_text(hwnd: HWND, text: &str) {
    let w = to_wide(text);
    unsafe {
        let _ = SetWindowTextW(hwnd, PCWSTR(w.as_ptr()));
    }
}

fn get_text(hwnd: HWND) -> String {
    unsafe {
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return String::new();
        }
        let mut buf = vec![0u16; (len + 1) as usize];
        let copied = GetWindowTextW(hwnd, &mut buf);
        String::from_utf16_lossy(&buf[..copied as usize])
    }
}

fn get_text_secret(hwnd: HWND) -> Zeroizing<String> {
    unsafe {
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return Zeroizing::new(String::new());
        }
        let mut buf = Zeroizing::new(vec![0u16; (len + 1) as usize]);
        let copied = GetWindowTextW(hwnd, &mut buf);
        Zeroizing::new(String::from_utf16_lossy(&buf[..copied as usize]))
    }
}

fn set_font(hwnd: HWND, font: HFONT) {
    unsafe {
        SendMessageW(hwnd, WM_SETFONT, WPARAM(font.0 as usize), LPARAM(1));
    }
}

fn ensure_class_registered(hinst: HINSTANCE) {
    REGISTER_CLASS_ONCE.call_once(|| unsafe {
        let icc = INITCOMMONCONTROLSEX {
            dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES,
        };
        let _ = InitCommonControlsEx(&icc);

        let class_w = to_wide(HOST_CLASS_NAME);
        let wc = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(host_wnd_proc),
            hInstance: hinst,
            hbrBackground: HBRUSH::default(),
            lpszClassName: PCWSTR(class_w.as_ptr()),
            ..Default::default()
        };
        let _ = RegisterClassW(&wc);
    });
}

fn create_dpi_font(face: &str, pt_size: i32, dpi_y: i32) -> HFONT {
    let height = -((pt_size * dpi_y) / 72);
    let face_w = to_wide(face);
    unsafe {
        CreateFontW(
            height,
            0,
            0,
            0,
            FW_NORMAL.0 as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET.0 as u32,
            OUT_DEFAULT_PRECIS.0 as u32,
            CLIP_DEFAULT_PRECIS.0 as u32,
            DEFAULT_QUALITY.0 as u32,
            (DEFAULT_PITCH.0 | FF_DONTCARE.0) as u32,
            PCWSTR(face_w.as_ptr()),
        )
    }
}

/// Used by `IPreviewHandler::TranslateAccelerator` to know if focus is currently in an EDIT input.
pub unsafe fn is_text_input_hwnd(host_hwnd: HWND, target: HWND) -> bool {
    if host_hwnd.0.is_null() || target.0.is_null() {
        return false;
    }
    if let Some(host) = clone_host_rc(host_hwnd) {
        if host.destroyed.get() {
            return false;
        }
        target == host.hwnd_pw_edit || target == host.hwnd_search_edit
    } else {
        false
    }
}

pub unsafe fn create_preview_window(
    hinst: HINSTANCE,
    parent: HWND,
    rect: RECT,
    source: ArchiveSource,
) -> Result<HWND, String> {
    ensure_class_registered(hinst);

    let class_w = to_wide(HOST_CLASS_NAME);
    let w = (rect.right - rect.left).max(100);
    let h = (rect.bottom - rect.top).max(100);

    let hwnd_host = CreateWindowExW(
        Default::default(),
        PCWSTR(class_w.as_ptr()),
        PCWSTR::null(),
        WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
        rect.left,
        rect.top,
        w,
        h,
        parent,
        None,
        hinst,
        None,
    )
    .map_err(|e| format!("CreateWindowExW(host) failed: {e}"))?;

    let hdc = GetDC(hwnd_host);
    let dpi_y = if !hdc.is_invalid() {
        let v = GetDeviceCaps(hdc, LOGPIXELSY);
        ReleaseDC(hwnd_host, hdc);
        v.max(96)
    } else {
        96
    };
    let dpi_scale = dpi_y as f32 / 96.0;

    let lang = PreviewLang::detect();
    let font_ui = create_dpi_font(
        lang.tr("Microsoft YaHei UI", "Microsoft JhengHei UI", "Segoe UI", "Yu Gothic UI"),
        9,
        dpi_y,
    );
    let font_mono = create_dpi_font("Consolas", 9, dpi_y);
    let theme = ThemeColors::detect();
    let brush_host = CreateSolidBrush(COLORREF(theme.bg_host));
    let brush_surface = CreateSolidBrush(COLORREF(theme.bg_surface));
    let brush_preview = CreateSolidBrush(COLORREF(theme.bg_preview));

    /// RAII cleanup guard ensuring zero Win32 HWND/GDI leaks if any child creation fails before handoff.
    struct InitCleanupGuard {
        armed: bool,
        hwnd_host: HWND,
        font_ui: HFONT,
        font_mono: HFONT,
        brush_host: HBRUSH,
        brush_surface: HBRUSH,
        brush_preview: HBRUSH,
    }
    impl Drop for InitCleanupGuard {
        fn drop(&mut self) {
            if self.armed {
                unsafe {
                    if !self.hwnd_host.0.is_null() {
                        let _ = DestroyWindow(self.hwnd_host);
                    }
                    let _ = DeleteObject(self.font_ui);
                    let _ = DeleteObject(self.font_mono);
                    let _ = DeleteObject(self.brush_host);
                    let _ = DeleteObject(self.brush_surface);
                    let _ = DeleteObject(self.brush_preview);
                }
            }
        }
    }
    let mut init_guard = InitCleanupGuard {
        armed: true,
        hwnd_host,
        font_ui,
        font_mono,
        brush_host,
        brush_surface,
        brush_preview,
    };

    let static_cls = to_wide("STATIC");
    let edit_cls = to_wide("EDIT");
    let button_cls = to_wide("BUTTON");

    let mk_child = |cls: PCWSTR, text: &str, style: WINDOW_STYLE, id: isize| -> Result<HWND, String> {
        let t = to_wide(text);
        CreateWindowExW(
            Default::default(),
            cls,
            PCWSTR(t.as_ptr()),
            WS_CHILD | WS_VISIBLE | style,
            0,
            0,
            10,
            10,
            hwnd_host,
            HMENU(id as *mut _),
            hinst,
            None,
        )
        .map_err(|e| format!("CreateWindowExW(child {id}) failed: {e}"))
    };

    let hwnd_pw_edit = mk_child(
        PCWSTR(edit_cls.as_ptr()),
        "",
        WS_BORDER | WS_TABSTOP | WINDOW_STYLE((ES_PASSWORD | ES_AUTOHSCROLL) as u32),
        IDC_PW_EDIT,
    )?;
    let hwnd_pw_btn = mk_child(
        PCWSTR(button_cls.as_ptr()),
        lang.tr("解锁", "解鎖", "Unlock", "解除"),
        WS_TABSTOP | WINDOW_STYLE(BS_PUSHBUTTON as u32),
        IDC_PW_BTN,
    )?;

    let hwnd_search_edit = mk_child(
        PCWSTR(edit_cls.as_ptr()),
        "",
        WS_BORDER | WS_TABSTOP | WINDOW_STYLE(ES_AUTOHSCROLL as u32),
        IDC_SEARCH_EDIT,
    )?;
    let cue = to_wide(lang.tr(
        "搜索正文内容（回车搜索）...",
        "搜尋內文（Enter 搜尋）...",
        "Search contents (Enter)...",
        "内容を検索 (Enter)...",
    ));
    SendMessageW(
        hwnd_search_edit,
        EM_SETCUEBANNER,
        WPARAM(1),
        LPARAM(cue.as_ptr() as isize),
    );
    let pw_cue = to_wide(lang.tr(
        "输入密码解锁（回车确认）...",
        "輸入密碼解鎖（Enter 確認）...",
        "Enter password to unlock...",
        "パスワードを入力して解除...",
    ));
    SendMessageW(
        hwnd_pw_edit,
        EM_SETCUEBANNER,
        WPARAM(1),
        LPARAM(pw_cue.as_ptr() as isize),
    );

    let hwnd_regex_chk = mk_child(
        PCWSTR(button_cls.as_ptr()),
        lang.tr("正则", "正規", "Regex", "正規"),
        WS_TABSTOP | WINDOW_STYLE(BS_AUTOCHECKBOX as u32),
        IDC_REGEX_CHK,
    )?;
    let hwnd_search_btn = mk_child(
        PCWSTR(button_cls.as_ptr()),
        lang.tr("搜索", "搜尋", "Search", "検索"),
        WS_TABSTOP | WINDOW_STYLE(BS_PUSHBUTTON as u32),
        IDC_SEARCH_BTN,
    )?;
    let hwnd_clear_btn = mk_child(
        PCWSTR(button_cls.as_ptr()),
        lang.tr("清除", "清除", "Clear", "クリア"),
        WS_TABSTOP | WINDOW_STYLE(BS_PUSHBUTTON as u32),
        IDC_CLEAR_BTN,
    )?;
    let hwnd_status = mk_child(PCWSTR(static_cls.as_ptr()), "", Default::default(), IDC_STATUS_LABEL)?;

    let hwnd_list = CreateWindowExW(
        Default::default(),
        WC_LISTVIEWW,
        PCWSTR::null(),
        WS_CHILD
            | WS_VISIBLE
            | WS_BORDER
            | WS_TABSTOP
            | WINDOW_STYLE(LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS),
        0,
        0,
        10,
        10,
        hwnd_host,
        HMENU(IDC_LISTVIEW as *mut _),
        hinst,
        None,
    )
    .map_err(|e| format!("CreateWindowExW(ListView) failed: {e}"))?;

    let ex_style = LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER;
    SendMessageW(
        hwnd_list,
        LVM_SETEXTENDEDLISTVIEWSTYLE,
        WPARAM(ex_style as usize),
        LPARAM(ex_style as isize),
    );
    SendMessageW(hwnd_list, LVM_SETBKCOLOR, WPARAM(0), LPARAM(theme.bg_surface as isize));
    SendMessageW(hwnd_list, LVM_SETTEXTBKCOLOR, WPARAM(0), LPARAM(theme.bg_surface as isize));
    SendMessageW(hwnd_list, LVM_SETTEXTCOLOR, WPARAM(0), LPARAM(theme.text_main as isize));
    apply_theme_name(hwnd_list, "DarkMode_Explorer", theme.dark);
    let lv_hdr = HWND(SendMessageW(hwnd_list, 0x101F, WPARAM(0), LPARAM(0)).0 as *mut _);
    apply_theme_name(lv_hdr, "DarkMode_ItemsView", theme.dark);
    if theme.dark {
        // Disable visual-style dark-text override on checkbox so WM_CTLCOLORSTATIC renders crisp light text
        call_set_window_theme(hwnd_regex_chk, "", Some(""));
        install_dark_header_subclass(hwnd_list, theme.text_main, theme.bg_surface);
    }
    apply_theme_name(hwnd_pw_btn, "DarkMode_Explorer", theme.dark);
    apply_theme_name(hwnd_search_btn, "DarkMode_Explorer", theme.dark);
    apply_theme_name(hwnd_clear_btn, "DarkMode_Explorer", theme.dark);

    let hwnd_preview = mk_child(
        PCWSTR(edit_cls.as_ptr()),
        "",
        WS_BORDER
            | WS_VSCROLL
            | WS_HSCROLL
            | WINDOW_STYLE((ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | ES_AUTOHSCROLL) as u32),
        IDC_PREVIEW_EDIT,
    )?;
    apply_theme_name(hwnd_preview, "DarkMode_Explorer", theme.dark);

    set_font(hwnd_pw_edit, font_ui);
    set_font(hwnd_pw_btn, font_ui);
    set_font(hwnd_search_edit, font_ui);
    set_font(hwnd_regex_chk, font_ui);
    set_font(hwnd_search_btn, font_ui);
    set_font(hwnd_clear_btn, font_ui);
    set_font(hwnd_status, font_ui);
    set_font(hwnd_list, font_ui);
    set_font(hwnd_preview, font_mono);

    install_enter_subclass(hwnd_search_edit, IDC_SEARCH_BTN);
    install_enter_subclass(hwnd_pw_edit, IDC_PW_BTN);

    let status_is_error = Arc::new(AtomicBool::new(false));
    let destroyed = Rc::new(Cell::new(false));
    let mut state = PreviewUiState {
        source,
        archive: None,
        needs_password: false,
        showing_search: false,
        show_preview_box: false,
        status_is_error: status_is_error.clone(),
        destroyed: destroyed.clone(),
        displayed_files: Vec::new(),
        search_hits: Vec::new(),
        preview_image: None,
        image_rect: RECT::default(),
        hwnd_host,
        hwnd_pw_edit,
        hwnd_pw_btn,
        hwnd_search_edit,
        hwnd_regex_chk,
        hwnd_search_btn,
        hwnd_clear_btn,
        hwnd_status,
        hwnd_list,
        hwnd_preview,
        lang,
        theme,
        brush_preview,
        dpi_scale,
    };

    state.try_open_archive(None, true);
    state.layout();

    let host_data = Rc::new(PreviewHostData {
        hwnd_pw_edit,
        hwnd_search_edit,
        hwnd_status,
        hwnd_preview,
        font_ui,
        font_mono,
        theme,
        brush_host,
        brush_surface,
        brush_preview,
        status_is_error,
        destroyed,
        state: RefCell::new(state),
    });
    let host_ptr = Rc::into_raw(host_data);
    SetWindowLongPtrW(hwnd_host, GWLP_USERDATA, host_ptr as isize);
    // Ownership of hwnd_host + GDI resources has transferred to WM_NCDESTROY; disarm early-error guard!
    init_guard.armed = false;
    let _ = ShowWindow(hwnd_host, SW_SHOW);
    let _ = UpdateWindow(hwnd_host);

    Ok(hwnd_host)
}

pub unsafe fn resize_preview_window(hwnd: HWND, rect: RECT) {
    let w = (rect.right - rect.left).max(1);
    let h = (rect.bottom - rect.top).max(1);
    let _ = SetWindowPos(
        hwnd,
        None,
        rect.left,
        rect.top,
        w,
        h,
        SWP_NOZORDER | SWP_NOACTIVATE,
    );
    if let Some(host) = clone_host_rc(hwnd) {
        if !host.destroyed.get() {
            if let Ok(mut state) = host.state.try_borrow_mut() {
                state.layout();
            }
        }
    }
    let _ = ShowWindow(hwnd, SW_SHOW);
    let _ = InvalidateRect(hwnd, None, true);
    let _ = UpdateWindow(hwnd);
}

pub unsafe fn focus_preview_window(hwnd: HWND) {
    if let Some(host) = clone_host_rc(hwnd) {
        if !host.destroyed.get() {
            let target = match host.state.try_borrow() {
                Ok(state) if state.needs_password => host.hwnd_pw_edit,
                Ok(_) => host.hwnd_search_edit,
                Err(_) => host.hwnd_search_edit,
            };
            let _ = SetFocus(target);
        }
    } else {
        let _ = SetFocus(hwnd);
    }
}

pub unsafe fn destroy_preview_window(hwnd: HWND) {
    if !hwnd.0.is_null() {
        let _ = DestroyWindow(hwnd);
    }
}

const SUBCLASS_ID_ENTER: usize = 0x4D5A_0001;
const SUBCLASS_ID_DARK_HDR: usize = 0x4D5A_0002;

unsafe fn install_enter_subclass(hwnd_edit: HWND, trigger_cmd_id: isize) {
    let _ = SetWindowSubclass(
        hwnd_edit,
        Some(enter_edit_subclass_proc),
        SUBCLASS_ID_ENTER,
        trigger_cmd_id as usize,
    );
}

unsafe extern "system" fn enter_edit_subclass_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    uidsubclass: usize,
    dwrefdata: usize,
) -> LRESULT {
    catch_unwind(AssertUnwindSafe(|| {
        match msg {
            WM_KEYDOWN if wparam.0 as u16 == VK_RETURN.0 => {
                let parent = GetParent(hwnd).unwrap_or_default();
                if !parent.0.is_null() {
                    let _ = PostMessageW(parent, WM_COMMAND, WPARAM(dwrefdata), LPARAM(0));
                }
                return LRESULT(0);
            }
            WM_CHAR if wparam.0 == 0x0D => {
                return LRESULT(0);
            }
            WM_NCDESTROY => {
                let _ = RemoveWindowSubclass(hwnd, Some(enter_edit_subclass_proc), uidsubclass);
            }
            _ => {}
        }
        DefSubclassProc(hwnd, msg, wparam, lparam)
    }))
    .unwrap_or_else(|_| DefSubclassProc(hwnd, msg, wparam, lparam))
}

struct DarkHeaderColors {
    text_color: u32,
    bk_color: u32,
}

unsafe fn install_dark_header_subclass(hwnd_list: HWND, text_color: u32, bk_color: u32) {
    let boxed = Box::new(DarkHeaderColors {
        text_color,
        bk_color,
    });
    let ptr = Box::into_raw(boxed);
    if !SetWindowSubclass(
        hwnd_list,
        Some(dark_list_subclass_proc),
        SUBCLASS_ID_DARK_HDR,
        ptr as usize,
    )
    .as_bool()
    {
        drop(Box::from_raw(ptr));
    }
}

unsafe extern "system" fn dark_list_subclass_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    uidsubclass: usize,
    dwrefdata: usize,
) -> LRESULT {
    catch_unwind(AssertUnwindSafe(|| {
        match msg {
            WM_NOTIFY if lparam.0 != 0 && dwrefdata != 0 => {
                let nmhdr = &*(lparam.0 as *const NMHDR);
                if nmhdr.code == NM_CUSTOMDRAW {
                    let nmcd = &*(lparam.0 as *const NMCUSTOMDRAW);
                    if nmcd.dwDrawStage == CDDS_PREPAINT {
                        return LRESULT(CDRF_NOTIFYITEMDRAW as isize);
                    }
                    if nmcd.dwDrawStage == CDDS_ITEMPREPAINT {
                        let colors = &*(dwrefdata as *const DarkHeaderColors);
                        SetTextColor(nmcd.hdc, COLORREF(colors.text_color));
                        SetBkColor(nmcd.hdc, COLORREF(colors.bk_color));
                        return LRESULT(CDRF_DODEFAULT as isize);
                    }
                }
            }
            WM_NCDESTROY => {
                let _ = RemoveWindowSubclass(hwnd, Some(dark_list_subclass_proc), uidsubclass);
                if dwrefdata != 0 {
                    drop(Box::from_raw(dwrefdata as *mut DarkHeaderColors));
                }
            }
            _ => {}
        }
        DefSubclassProc(hwnd, msg, wparam, lparam)
    }))
    .unwrap_or_else(|_| DefSubclassProc(hwnd, msg, wparam, lparam))
}

unsafe extern "system" fn host_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    catch_unwind(AssertUnwindSafe(|| host_wnd_proc_inner(hwnd, msg, wparam, lparam)))
        .unwrap_or_else(|_| DefWindowProcW(hwnd, msg, wparam, lparam))
}

unsafe fn host_wnd_proc_inner(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_NCDESTROY {
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const PreviewHostData;
        if !ptr.is_null() {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            let host = Rc::from_raw(ptr);
            host.destroyed.set(true);
            drop(host);
        }
        return LRESULT(0);
    }

    let Some(host) = clone_host_rc(hwnd) else {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    };
    if host.destroyed.get() {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }

    match msg {
        WM_SIZE => {
            if let Ok(mut state) = host.state.try_borrow_mut() {
                state.layout();
            }
            return LRESULT(0);
        }
        WM_APP_AUTO_PREVIEW => {
            if let Ok(mut state) = host.state.try_borrow_mut() {
                if !state.needs_password && state.archive.is_some() && !state.showing_search {
                    state.preview_first_text_file();
                    if !host.destroyed.get() {
                        state.update_control_visibility();
                        state.layout();
                    }
                }
            }
            return LRESULT(0);
        }
        WM_ERASEBKGND => {
            let hdc = HDC(wparam.0 as *mut _);
            let mut rc = RECT::default();
            let _ = GetClientRect(hwnd, &mut rc);
            FillRect(hdc, &rc, host.brush_host);
            return LRESULT(1);
        }
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            let hdc = BeginPaint(hwnd, &mut ps);
            if let Ok(state) = host.state.try_borrow() {
                if state.show_preview_box {
                    if let Some(ref img) = state.preview_image {
                        let rc = state.image_rect;
                        let box_w = (rc.right - rc.left).max(1);
                        let box_h = (rc.bottom - rc.top).max(1);
                        FillRect(hdc, &rc, state.brush_preview);

                        let pad = state.px(6);
                        let avail_w = (box_w - pad * 2).max(1) as f64;
                        let avail_h = (box_h - pad * 2).max(1) as f64;
                        let scale = (avail_w / img.width as f64)
                            .min(avail_h / img.height as f64)
                            .min(1.0);
                        let draw_w = ((img.width as f64 * scale).round() as i32).max(1);
                        let draw_h = ((img.height as f64 * scale).round() as i32).max(1);
                        let draw_x = rc.left + (box_w - draw_w) / 2;
                        let draw_y = rc.top + (box_h - draw_h) / 2;

                        let bmi = BITMAPINFO {
                            bmiHeader: BITMAPINFOHEADER {
                                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                                biWidth: img.width,
                                biHeight: -img.height, // top-down DIB
                                biPlanes: 1,
                                biBitCount: 32,
                                biCompression: BI_RGB.0,
                                ..Default::default()
                            },
                            ..Default::default()
                        };
                        SetStretchBltMode(hdc, HALFTONE);
                        let _ = SetBrushOrgEx(hdc, 0, 0, None);
                        StretchDIBits(
                            hdc,
                            draw_x,
                            draw_y,
                            draw_w,
                            draw_h,
                            0,
                            0,
                            img.width,
                            img.height,
                            Some(img.bgra.as_ptr() as *const _),
                            &bmi,
                            DIB_RGB_COLORS,
                            SRCCOPY,
                        );
                    }
                }
            }
            let _ = EndPaint(hwnd, &ps);
            return LRESULT(0);
        }
        WM_CTLCOLOREDIT => {
            let hdc = HDC(wparam.0 as *mut _);
            SetTextColor(hdc, COLORREF(host.theme.text_main));
            SetBkColor(hdc, COLORREF(host.theme.bg_surface));
            return LRESULT(host.brush_surface.0 as isize);
        }
        WM_CTLCOLORSTATIC => {
            let hdc = HDC(wparam.0 as *mut _);
            let ctrl = HWND(lparam.0 as *mut _);
            if ctrl == host.hwnd_preview {
                SetTextColor(hdc, COLORREF(host.theme.text_main));
                SetBkColor(hdc, COLORREF(host.theme.bg_preview));
                return LRESULT(host.brush_preview.0 as isize);
            }
            if ctrl == host.hwnd_status {
                let clr = if host.status_is_error.load(Ordering::Relaxed) {
                    host.theme.text_error
                } else {
                    host.theme.text_muted
                };
                SetTextColor(hdc, COLORREF(clr));
                SetBkColor(hdc, COLORREF(host.theme.bg_host));
                return LRESULT(host.brush_host.0 as isize);
            }
            SetTextColor(hdc, COLORREF(host.theme.text_main));
            SetBkColor(hdc, COLORREF(host.theme.bg_host));
            return LRESULT(host.brush_host.0 as isize);
        }
        WM_COMMAND => {
            let id = (wparam.0 & 0xFFFF) as isize;
            let notify_code = ((wparam.0 >> 16) & 0xFFFF) as u16;
            // Only act on BN_CLICKED (0) and our Enter-key PostMessageW (high word 0).
            if notify_code == 0 {
                if let Ok(mut state) = host.state.try_borrow_mut() {
                    match id {
                        IDC_PW_BTN => state.handle_unlock(),
                        IDC_SEARCH_BTN => state.handle_search(),
                        IDC_CLEAR_BTN => state.handle_clear_search(),
                        _ => {}
                    }
                }
            }
            return LRESULT(0);
        }
        WM_NOTIFY if lparam.0 != 0 => {
            if let Ok(mut state) = host.state.try_borrow_mut() {
                let nmhdr = &*(lparam.0 as *const NMHDR);
                if nmhdr.idFrom == IDC_LISTVIEW as usize {
                    if nmhdr.code == LVN_ITEMCHANGED {
                        let nmlv = &*(lparam.0 as *const NMLISTVIEW);
                        if (nmlv.uNewState & 0x2) != 0 && (nmlv.uOldState & 0x2) == 0 && nmlv.iItem >= 0 {
                            state.handle_row_selected(nmlv.iItem as usize);
                        }
                    } else if nmhdr.code == NM_DBLCLK {
                        let nmia = &*(lparam.0 as *const NMITEMACTIVATE);
                        if nmia.iItem >= 0 {
                            state.handle_row_activated(nmia.iItem as usize);
                        }
                    } else if nmhdr.code == NM_RETURN {
                        let sel = SendMessageW(
                            state.hwnd_list,
                            LVM_GETNEXTITEM,
                            WPARAM(usize::MAX),
                            LPARAM(LVNI_SELECTED as isize),
                        )
                        .0 as i32;
                        if sel >= 0 {
                            state.handle_row_activated(sel as usize);
                        }
                    }
                }
            }
            return LRESULT(0);
        }
        _ => {}
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

impl PreviewUiState {
    fn px(&self, v: i32) -> i32 {
        ((v as f32) * self.dpi_scale).round() as i32
    }

    fn set_status(&mut self, msg: &str, is_error: bool) {
        if self.destroyed.get() {
            return;
        }
        self.status_is_error.store(is_error, Ordering::Relaxed);
        set_text(self.hwnd_status, msg);
        unsafe {
            let _ = InvalidateRect(self.hwnd_status, None, true);
        }
    }

    fn try_open_archive(&mut self, password: Option<&str>, defer_preview: bool) {
        match self.source.open(password) {
            Ok(arc) => {
                if self.destroyed.get() {
                    return;
                }
                let h = arc.header();
                let unlocked = !h.encryption_mode.is_encrypted() || password.is_some();
                self.needs_password = !unlocked;
                self.archive = Some(arc);
                self.populate_file_list();
                if self.needs_password {
                    self.show_preview_box = false;
                } else if defer_preview {
                    // Defer initial text preview until right after DoPreview() returns so Explorer
                    // paints the file list immediately (< 30ms) even on multi-GB solid .mzx archives.
                    self.show_preview_box = false;
                    unsafe {
                        let _ = PostMessageW(
                            self.hwnd_host,
                            WM_APP_AUTO_PREVIEW,
                            WPARAM(0),
                            LPARAM(0),
                        );
                    }
                } else {
                    self.preview_first_text_file();
                }
            }
            Err(MizarError::PasswordRequired) => {
                self.archive = None;
                self.needs_password = true;
                self.show_preview_box = false;
                self.clear_listview();
                self.set_status(
                    self.lang.tr(
                        "隐身加密压缩包，输入密码后查看",
                        "全加密壓縮包，輸入密碼後檢視",
                        "Encrypted archive. Enter password to view.",
                        "暗号化アーカイブです。パスワードを入力してください。",
                    ),
                    false,
                );
            }
            Err(MizarError::Crypto(_)) => {
                self.needs_password = true;
                self.set_status(
                    self.lang.tr(
                        "密码错误，请重新输入",
                        "密碼錯誤，請重新輸入",
                        "Incorrect password. Try again.",
                        "パスワードが正しくありません。",
                    ),
                    true,
                );
            }
            Err(e) => {
                self.archive = None;
                self.needs_password = false;
                self.show_preview_box = false;
                self.clear_listview();
                let prefix = self.lang.tr("无法读取压缩包：", "無法讀取壓縮包：", "Failed to read archive: ", "アーカイブ読み込みエラー: ");
                self.set_status(&format!("{prefix}{e}"), true);
            }
        }
        self.update_control_visibility();
        self.layout();
    }

    fn handle_unlock(&mut self) {
        let pw = get_text_secret(self.hwnd_pw_edit);
        if pw.is_empty() {
            self.set_status(
                self.lang.tr("请输入密码", "請輸入密碼", "Enter a password", "パスワードを入力してください"),
                true,
            );
            return;
        }
        self.set_status(
            self.lang.tr("正在验证密码...", "正在驗證密碼...", "Verifying password...", "パスワードを確認中..."),
            false,
        );
        self.try_open_archive(Some(pw.as_str()), false);
        if !self.needs_password {
            set_text(self.hwnd_pw_edit, "");
        }
    }

    fn handle_search(&mut self) {
        let Some(ref arc) = self.archive else {
            return;
        };
        if self.needs_password {
            self.set_status(
                self.lang.tr("请先解锁后再搜索", "請先解鎖後再搜尋", "Unlock archive before searching", "検索前にロック解除してください"),
                true,
            );
            return;
        }
        let query = get_text(self.hwnd_search_edit);
        let query = query.trim();
        if query.is_empty() {
            self.populate_file_list();
            self.update_control_visibility();
            self.layout();
            return;
        }
        let is_regex = unsafe { SendMessageW(self.hwnd_regex_chk, BM_GETCHECK, WPARAM(0), LPARAM(0)).0 != 0 };
        let opts = SearchOptions {
            regex: is_regex,
            case_insensitive: true,
            max_matches: Some(500),
        };
        match arc.search(query, &opts) {
            Ok(report) => {
                if self.destroyed.get() {
                    return;
                }
                let ms = report.elapsed_us as f64 / 1000.0;
                let msg = match self.lang {
                    PreviewLang::ZhCn => format!(
                        "命中 {} 处 · 扫描 {}/{} 块 · {:.2} ms",
                        report.hits.len(),
                        report.candidate_chunks,
                        report.total_chunks,
                        ms
                    ),
                    PreviewLang::ZhTw => format!(
                        "找到 {} 處 · 掃描 {}/{} 塊 · {:.2} ms",
                        report.hits.len(),
                        report.candidate_chunks,
                        report.total_chunks,
                        ms
                    ),
                    PreviewLang::En => format!(
                        "{} matches · {}/{} chunks · {:.2} ms",
                        report.hits.len(),
                        report.candidate_chunks,
                        report.total_chunks,
                        ms
                    ),
                    PreviewLang::Ja => format!(
                        "{} 件一致 · {}/{} チャンク · {:.2} ms",
                        report.hits.len(),
                        report.candidate_chunks,
                        report.total_chunks,
                        ms
                    ),
                };
                self.set_status(&msg, false);
                self.populate_search_results(report.hits);
                self.update_control_visibility();
                self.layout();
            }
            Err(e) => {
                let prefix = self.lang.tr("搜索失败：", "搜尋失敗：", "Search failed: ", "検索エラー: ");
                self.set_status(&format!("{prefix}{e}"), true);
            }
        }
    }

    fn handle_clear_search(&mut self) {
        set_text(self.hwnd_search_edit, "");
        self.populate_file_list();
        self.preview_first_text_file();
        self.update_control_visibility();
        self.layout();
    }

    fn clear_listview(&mut self) {
        unsafe {
            SendMessageW(self.hwnd_list, LVM_DELETEALLITEMS, WPARAM(0), LPARAM(0));
            while SendMessageW(self.hwnd_list, LVM_DELETECOLUMN, WPARAM(0), LPARAM(0)).0 != 0 {}
        }
        self.displayed_files.clear();
        self.search_hits.clear();
    }

    fn set_columns(&self, cols: &[(&str, i32, i32)]) {
        unsafe {
            while SendMessageW(self.hwnd_list, LVM_DELETECOLUMN, WPARAM(0), LPARAM(0)).0 != 0 {}
            for (idx, (title, width, fmt)) in cols.iter().enumerate() {
                let mut w = to_wide(title);
                let col = LVCOLUMNW {
                    mask: LVCF_FMT | LVCF_WIDTH | LVCF_TEXT,
                    fmt: windows::Win32::UI::Controls::LVCOLUMNW_FORMAT(*fmt),
                    cx: self.px(*width),
                    pszText: PWSTR(w.as_mut_ptr()),
                    ..Default::default()
                };
                SendMessageW(
                    self.hwnd_list,
                    LVM_INSERTCOLUMNW,
                    WPARAM(idx),
                    LPARAM(&col as *const _ as isize),
                );
            }
        }
    }

    fn insert_row(&self, row_idx: i32, cols: &[&str]) {
        if cols.is_empty() {
            return;
        }
        unsafe {
            let mut w0 = to_wide(cols[0]);
            let item = LVITEMW {
                mask: LVIF_TEXT,
                iItem: row_idx,
                iSubItem: 0,
                pszText: PWSTR(w0.as_mut_ptr()),
                ..Default::default()
            };
            SendMessageW(
                self.hwnd_list,
                LVM_INSERTITEMW,
                WPARAM(0),
                LPARAM(&item as *const _ as isize),
            );

            for (sub_idx, text) in cols.iter().enumerate().skip(1) {
                let mut ws = to_wide(text);
                let sub = LVITEMW {
                    mask: LVIF_TEXT,
                    iItem: row_idx,
                    iSubItem: sub_idx as i32,
                    pszText: PWSTR(ws.as_mut_ptr()),
                    ..Default::default()
                };
                SendMessageW(
                    self.hwnd_list,
                    LVM_SETITEMTEXTW,
                    WPARAM(row_idx as usize),
                    LPARAM(&sub as *const _ as isize),
                );
            }
        }
    }

    fn populate_file_list(&mut self) {
        if self.destroyed.get() {
            return;
        }
        unsafe {
            SendMessageW(self.hwnd_list, WM_SETREDRAW, WPARAM(0), LPARAM(0));
        }
        self.clear_listview();
        self.showing_search = false;
        self.set_columns(&[
            (self.lang.tr("文件路径", "檔案路徑", "Path", "パス"), 190, LVCFMT_LEFT.0),
            (self.lang.tr("原始大小", "原始大小", "Size", "元サイズ"), 76, LVCFMT_RIGHT.0),
            (self.lang.tr("压缩后", "壓縮後", "Packed", "圧縮後"), 80, LVCFMT_RIGHT.0),
            (self.lang.tr("修改日期", "修改日期", "Modified", "更新日時"), 116, LVCFMT_LEFT.0),
            (self.lang.tr("校验值", "校驗值", "BLAKE3", "チェックサム"), 102, LVCFMT_LEFT.0),
            (self.lang.tr("附加信息", "附加資訊", "Extra", "付加情報"), 148, LVCFMT_LEFT.0),
        ]);

        let Some(ref arc) = self.archive else {
            unsafe {
                SendMessageW(self.hwnd_list, WM_SETREDRAW, WPARAM(1), LPARAM(0));
            }
            return;
        };
        let files = arc.files();
        let raw_total: u64 = files.iter().map(|f| f.size).sum();
        let ratio = if raw_total > 0 {
            (arc.archive_size() as f64 / raw_total as f64) * 100.0
        } else {
            100.0
        };
        let cap = files.len().min(5000);
        unsafe {
            SendMessageW(self.hwnd_list, LVM_SETITEMCOUNT, WPARAM(cap), LPARAM(0));
        }
        let mut paths = Vec::with_capacity(cap);
        for (i, entry) in files.iter().take(cap).enumerate() {
            let size_s = format_bytes(entry.size);
            let (packed, is_solid) = arc.file_compressed_size(entry);
            let packed_s = if is_solid {
                format!("~{}", format_bytes(packed))
            } else {
                format_bytes(packed)
            };
            let mtime_s = format_local_mtime(entry.mtime);
            let hash_s = format_blake3_short(&entry.file_blake3);
            let extra_s = format_preview_extra_info(arc, entry, is_solid, self.lang);
            self.insert_row(
                i as i32,
                &[&entry.path, &size_s, &packed_s, &mtime_s, &hash_s, &extra_s],
            );
            paths.push(entry.path.clone());
        }
        unsafe {
            SendMessageW(self.hwnd_list, WM_SETREDRAW, WPARAM(1), LPARAM(0));
            let _ = InvalidateRect(self.hwnd_list, None, true);
        }
        self.displayed_files = paths;
        let lock_hint = if self.needs_password {
            self.lang.tr(" · 已加密", " · 已加密", " · Encrypted", " · 暗号化").to_string()
        } else if let Some(scope) = arc.access_scope() {
            format!(
                "{}{}",
                self.lang.tr(" · 钥匙:", " · 金鑰:", " · Key: ", " · キー: "),
                scope.label
            )
        } else {
            String::new()
        };
        let summary = match self.lang {
            PreviewLang::ZhCn => format!(
                "{} 个文件 · {} → {} ({:.1}%){}",
                files.len(),
                format_bytes(raw_total),
                format_bytes(arc.archive_size()),
                ratio,
                lock_hint
            ),
            PreviewLang::ZhTw => format!(
                "{} 個檔案 · {} → {} ({:.1}%){}",
                files.len(),
                format_bytes(raw_total),
                format_bytes(arc.archive_size()),
                ratio,
                lock_hint
            ),
            PreviewLang::En => format!(
                "{} files · {} → {} ({:.1}%){}",
                files.len(),
                format_bytes(raw_total),
                format_bytes(arc.archive_size()),
                ratio,
                lock_hint
            ),
            PreviewLang::Ja => format!(
                "{} ファイル · {} → {} ({:.1}%){}",
                files.len(),
                format_bytes(raw_total),
                format_bytes(arc.archive_size()),
                ratio,
                lock_hint
            ),
        };
        self.set_status(&summary, false);
    }

    fn populate_search_results(&mut self, hits: Vec<SearchHit>) {
        unsafe {
            SendMessageW(self.hwnd_list, WM_SETREDRAW, WPARAM(0), LPARAM(0));
        }
        self.clear_listview();
        self.showing_search = true;
        self.set_columns(&[
            (self.lang.tr("文件", "檔案", "File", "ファイル"), 150, LVCFMT_LEFT.0),
            (self.lang.tr("行号", "行號", "Line", "行"), 50, LVCFMT_RIGHT.0),
            (self.lang.tr("内容", "內容", "Match", "一致行"), 220, LVCFMT_LEFT.0),
        ]);
        unsafe {
            SendMessageW(self.hwnd_list, LVM_SETITEMCOUNT, WPARAM(hits.len()), LPARAM(0));
        }

        for (i, h) in hits.iter().enumerate() {
            let line_s = format!("L{}", h.line_number);
            let snippet: String = h.line_text.trim().chars().take(180).collect();
            self.insert_row(i as i32, &[&h.path, &line_s, &snippet]);
        }
        unsafe {
            SendMessageW(self.hwnd_list, WM_SETREDRAW, WPARAM(1), LPARAM(0));
            let _ = InvalidateRect(self.hwnd_list, None, true);
        }
        self.search_hits = hits;

        if !self.search_hits.is_empty() {
            self.show_preview_box = true;
            self.handle_row_selected(0);
        } else {
            self.show_preview_box = false;
        }
    }

    fn preview_first_text_file(&mut self) {
        self.preview_image = None;
        let first_text = self
            .archive
            .as_ref()
            .and_then(|a| a.files().iter().find(|f| f.is_text).map(|f| f.path.clone()));
        if let Some(p) = first_text {
            self.show_preview_box = true;
            self.load_text_preview(&p, None);
        } else {
            self.show_preview_box = false;
        }
    }

    fn load_image_preview(&mut self, archive_path: &str) -> bool {
        const MAX_PREVIEW_IMG_BYTES: usize = 16 * 1024 * 1024;
        const MAX_PREVIEW_PIXELS: u64 = 36_000_000;
        let Some(ref arc) = self.archive else {
            return false;
        };
        // Pre-check archive entry size BEFORE decompressing into RAM inside prevhost.exe!
        if let Some(ent) = arc.files().iter().find(|e| e.path == archive_path) {
            if ent.size == 0 || ent.size > MAX_PREVIEW_IMG_BYTES as u64 {
                return false;
            }
        }
        let Ok(bytes) = arc.read_file(archive_path) else {
            return false;
        };
        if bytes.is_empty() || bytes.len() > MAX_PREVIEW_IMG_BYTES {
            return false;
        }
        // Header-only dimension check BEFORE pixel allocation (blocks PNG/GIF decompression bombs!)
        let Ok(dim_reader) = image::ImageReader::new(std::io::Cursor::new(&bytes)).with_guessed_format() else {
            return false;
        };
        let Ok((hdr_w, hdr_h)) = dim_reader.into_dimensions() else {
            return false;
        };
        if hdr_w == 0
            || hdr_h == 0
            || (hdr_w as u64).saturating_mul(hdr_h as u64) > MAX_PREVIEW_PIXELS
        {
            return false;
        }
        let Ok(mut dec_reader) = image::ImageReader::new(std::io::Cursor::new(&bytes)).with_guessed_format() else {
            return false;
        };
        let mut limits = image::Limits::default();
        limits.max_image_width = Some(16_384);
        limits.max_image_height = Some(16_384);
        limits.max_alloc = Some(192 * 1024 * 1024);
        dec_reader.limits(limits);
        let Ok(dyn_img) = dec_reader.decode() else {
            return false;
        };
        let rgba = dyn_img.to_rgba8();
        let (w, h) = rgba.dimensions();
        if w == 0 || h == 0 || (w as u64).saturating_mul(h as u64) > MAX_PREVIEW_PIXELS {
            return false;
        }
        // Alpha-blend onto theme preview background and convert RGBA -> BGRA for GDI StretchDIBits
        let bg_r = (self.theme.bg_preview & 0xFF) as u32;
        let bg_g = ((self.theme.bg_preview >> 8) & 0xFF) as u32;
        let bg_b = ((self.theme.bg_preview >> 16) & 0xFF) as u32;
        let raw = rgba.into_raw();
        let mut bgra = Vec::with_capacity(raw.len());
        for px in raw.chunks_exact(4) {
            let a = px[3] as u32;
            let inv = 255 - a;
            let r = (px[0] as u32 * a + bg_r * inv) / 255;
            let g = (px[1] as u32 * a + bg_g * inv) / 255;
            let b = (px[2] as u32 * a + bg_b * inv) / 255;
            bgra.push(b as u8);
            bgra.push(g as u8);
            bgra.push(r as u8);
            bgra.push(255);
        }
        self.preview_image = Some(DecodedPreviewImage {
            bgra,
            width: w as i32,
            height: h as i32,
        });
        true
    }

    fn handle_row_selected(&mut self, row: usize) {
        if self.needs_password {
            return;
        }
        if self.showing_search {
            if let Some(hit) = self.search_hits.get(row).cloned() {
                self.preview_image = None;
                // Explorer preview pane stays strictly read-only in-RAM; Office/PDF opens via Mizar GUI.
                if is_native_office_or_pdf(&hit.path) {
                    self.show_preview_box = false;
                    let name = hit.path.rsplit('/').next().unwrap_or(&hit.path);
                    let msg = match self.lang {
                        PreviewLang::ZhCn => format!("「{name}」需用本机软件打开：请双击左侧压缩包进入 Mizar 主窗口"),
                        PreviewLang::ZhTw => format!("「{name}」需用本機軟體開啟：請雙擊左側壓縮包進入 Mizar 主視窗"),
                        PreviewLang::En => format!("Double-click the archive to open \"{name}\" in Mizar"),
                        PreviewLang::Ja => format!("「{name}」を開くにはアーカイブをダブルクリックして Mizar を起動してください"),
                    };
                    self.set_status(&msg, false);
                } else {
                    self.show_preview_box = true;
                    self.load_text_preview(&hit.path, Some(hit.line_number));
                }
                self.update_control_visibility();
                self.layout();
            }
        } else if let Some(path) = self.displayed_files.get(row).cloned() {
            let entry_meta = self.archive.as_ref().and_then(|a| {
                a.files().iter().find(|f| f.path == path).map(|f| {
                    let (packed, is_solid) = a.file_compressed_size(f);
                    let packed_s = if is_solid {
                        format!("~{}", format_bytes(packed))
                    } else {
                        format_bytes(packed)
                    };
                    let mtime_s = format_local_mtime(f.mtime);
                    let hash_s = format_blake3_short(&f.file_blake3);
                    let extra_s = format_preview_extra_info(a, f, is_solid, self.lang);
                    (f.is_text, format_bytes(f.size), packed_s, mtime_s, hash_s, extra_s)
                })
            });
            let is_text = entry_meta.as_ref().map(|m| m.0).unwrap_or(false);
            let name = path.rsplit('/').next().unwrap_or(&path);
            if is_text {
                self.preview_image = None;
                self.show_preview_box = true;
                self.load_text_preview(&path, None);
                if let Some((_, raw_s, packed_s, mtime_s, hash_s, _)) = &entry_meta {
                    self.set_status(
                        &format!("{name} · {raw_s} → {packed_s} · {mtime_s} · BLAKE3 {hash_s}"),
                        false,
                    );
                }
            } else if is_image_file(&path) {
                if self.load_image_preview(&path) {
                    self.show_preview_box = true;
                    let msg = match self.lang {
                        PreviewLang::ZhCn => format!("内存预览「{name}」· 用本机软件打开请双击左侧压缩包进 Mizar"),
                        PreviewLang::ZhTw => format!("記憶體預覽「{name}」· 用本機軟體開啟請雙擊左側壓縮包進 Mizar"),
                        PreviewLang::En => format!("Previewing \"{name}\" in RAM · double-click archive to open in Mizar"),
                        PreviewLang::Ja => format!("「{name}」をメモリ上でプレビュー中 · 開くには Mizar を起動してください"),
                    };
                    self.set_status(&msg, false);
                } else {
                    self.preview_image = None;
                    self.show_preview_box = false;
                    let msg = match self.lang {
                        PreviewLang::ZhCn => format!("用本机软件查看「{name}」：请双击左侧压缩包进入 Mizar 主窗口"),
                        PreviewLang::ZhTw => format!("用本機軟體檢視「{name}」：請雙擊左側壓縮包進入 Mizar 主視窗"),
                        PreviewLang::En => format!("Double-click the archive to view \"{name}\" in Mizar"),
                        PreviewLang::Ja => format!("「{name}」を表示するにはアーカイブをダブルクリックして Mizar を開いてください"),
                    };
                    self.set_status(&msg, false);
                }
            } else if is_native_office_or_pdf(&path) {
                self.preview_image = None;
                self.show_preview_box = false;
                let msg = match self.lang {
                    PreviewLang::ZhCn => format!("「{name}」支持免解压搜正文 · 用本机软件打开请双击左侧压缩包进 Mizar"),
                    PreviewLang::ZhTw => format!("「{name}」支援免解壓搜內文 · 用本機軟體開啟請雙擊左側壓縮包進 Mizar"),
                    PreviewLang::En => format!("\"{name}\" is text-searchable · double-click archive to open in Mizar"),
                    PreviewLang::Ja => format!("「{name}」は本文検索に対応 · 開くには Mizar を起動してください"),
                };
                self.set_status(&msg, false);
            } else {
                self.preview_image = None;
                self.show_preview_box = false;
                if let Some((_, raw_s, packed_s, mtime_s, hash_s, extra_s)) = &entry_meta {
                    self.set_status(
                        &format!("{name} · {raw_s} → {packed_s} · {mtime_s} · BLAKE3 {hash_s} · {extra_s}"),
                        false,
                    );
                }
            }
            if self.destroyed.get() {
                return;
            }
            self.update_control_visibility();
            self.layout();
            unsafe {
                let _ = InvalidateRect(self.hwnd_host, None, true);
            }
        }
    }

    fn handle_row_activated(&mut self, row: usize) {
        if self.needs_password {
            self.set_status(
                self.lang.tr(
                    "请先输入密码解锁后再浏览",
                    "請先輸入密碼解鎖後再瀏覽",
                    "Enter password to unlock first",
                    "先にパスワードを入力して解除してください",
                ),
                true,
            );
            return;
        }
        let path = if self.showing_search {
            self.search_hits.get(row).map(|h| h.path.clone())
        } else {
            self.displayed_files.get(row).cloned()
        };
        let Some(path) = path else {
            return;
        };
        let name = path.rsplit('/').next().unwrap_or(&path);
        // Windows Explorer hosts preview panes inside Low-IL prevhost.exe (read-only sandbox),
        // where spawned desktop apps like Word/Excel cannot write temp/working files.
        // Keep the preview pane 100% zero-disk read-only and guide the user to Mizar GUI.
        let msg = match self.lang {
            PreviewLang::ZhCn => format!("预览窗格为只读沙箱：请双击左侧压缩包进入 Mizar 主窗口，再双击打开「{name}」"),
            PreviewLang::ZhTw => format!("預覽窗格為唯讀沙箱：請雙擊左側壓縮包進入 Mizar 主視窗，再雙擊開啟「{name}」"),
            PreviewLang::En => format!("Preview pane is read-only: double-click the archive to open \"{name}\" in Mizar"),
            PreviewLang::Ja => format!("プレビューは読み取り専用です。アーカイブをダブルクリックして Mizar から「{name}」を開いてください"),
        };
        self.set_status(&msg, false);
    }

    fn load_text_preview(&self, archive_path: &str, highlight_line: Option<usize>) {
        const PREVIEW_LIMIT: usize = 128 * 1024;
        let Some(ref arc) = self.archive else {
            return;
        };
        match arc.read_file_prefix(archive_path, PREVIEW_LIMIT) {
            Ok((bytes, total_sz)) => {
                if self.destroyed.get() {
                    return;
                }
                let text = String::from_utf8_lossy(&bytes);
                let mut out = String::with_capacity(bytes.len() + 2048);
                for (idx, line) in text.lines().enumerate() {
                    let ln = idx + 1;
                    let marker = if highlight_line == Some(ln) { "▶ " } else { "  " };
                    out.push_str(&format!("{marker}{ln:>4} | {line}\r\n"));
                }
                if total_sz > bytes.len() as u64 {
                    let trunc = match self.lang {
                        PreviewLang::ZhCn => format!("\r\n... [仅预览前 128 KiB / 完整大小 {}]", format_bytes(total_sz)),
                        PreviewLang::ZhTw => format!("\r\n... [僅預覽前 128 KiB / 完整大小 {}]", format_bytes(total_sz)),
                        PreviewLang::En => format!("\r\n... [previewing first 128 KiB / total {}]", format_bytes(total_sz)),
                        PreviewLang::Ja => format!("\r\n... [先頭 128 KiB のみ表示 / 合計 {}]", format_bytes(total_sz)),
                    };
                    out.push_str(&trunc);
                }
                set_text(self.hwnd_preview, &out);
                if let Some(ln) = highlight_line {
                    let scroll = ln.saturating_sub(3) as isize;
                    unsafe {
                        SendMessageW(self.hwnd_preview, EM_LINESCROLL, WPARAM(0), LPARAM(scroll));
                    }
                }
            }
            Err(e) => {
                let prefix = self.lang.tr("预览失败：", "預覽失敗：", "Preview failed: ", "プレビュー失敗: ");
                set_text(self.hwnd_preview, &format!("{prefix}{e}"));
            }
        }
    }

    fn update_control_visibility(&self) {
        if self.destroyed.get() {
            return;
        }
        let pw_cmd = if self.needs_password { SW_SHOW } else { SW_HIDE };
        let search_cmd = if self.archive.is_some() && !self.needs_password {
            SW_SHOW
        } else {
            SW_HIDE
        };
        let list_cmd = if self.archive.is_some() { SW_SHOW } else { SW_HIDE };
        let prev_cmd = if self.show_preview_box && self.preview_image.is_none() {
            SW_SHOW
        } else {
            SW_HIDE
        };
        unsafe {
            let _ = ShowWindow(self.hwnd_pw_edit, pw_cmd);
            let _ = ShowWindow(self.hwnd_pw_btn, pw_cmd);

            let _ = ShowWindow(self.hwnd_search_edit, search_cmd);
            let _ = ShowWindow(self.hwnd_regex_chk, search_cmd);
            let _ = ShowWindow(self.hwnd_search_btn, search_cmd);
            let _ = ShowWindow(self.hwnd_clear_btn, search_cmd);

            let _ = ShowWindow(self.hwnd_list, list_cmd);
            let _ = ShowWindow(self.hwnd_preview, prev_cmd);
        }
    }

    fn auto_fit_columns(&self, list_w: i32) {
        let usable = (list_w - self.px(24)).max(120);
        unsafe {
            if self.showing_search {
                let c1 = self.px(52);
                let c0 = ((usable - c1) * 42 / 100).max(self.px(90));
                let c2 = (usable - c1 - c0).max(self.px(90));
                SendMessageW(self.hwnd_list, LVM_SETCOLUMNWIDTH, WPARAM(0), LPARAM(c0 as isize));
                SendMessageW(self.hwnd_list, LVM_SETCOLUMNWIDTH, WPARAM(1), LPARAM(c1 as isize));
                SendMessageW(self.hwnd_list, LVM_SETCOLUMNWIDTH, WPARAM(2), LPARAM(c2 as isize));
            } else {
                let c1 = self.px(74);
                let c2 = self.px(78);
                let c3 = self.px(114);
                let c4 = self.px(100);
                let c5 = self.px(142);
                let fixed_all = c1 + c2 + c3 + c4 + c5;
                let c0 = if usable >= fixed_all + self.px(150) {
                    usable - fixed_all
                } else {
                    (usable - c1 - c2).clamp(self.px(140), self.px(230))
                };
                SendMessageW(self.hwnd_list, LVM_SETCOLUMNWIDTH, WPARAM(0), LPARAM(c0 as isize));
                SendMessageW(self.hwnd_list, LVM_SETCOLUMNWIDTH, WPARAM(1), LPARAM(c1 as isize));
                SendMessageW(self.hwnd_list, LVM_SETCOLUMNWIDTH, WPARAM(2), LPARAM(c2 as isize));
                SendMessageW(self.hwnd_list, LVM_SETCOLUMNWIDTH, WPARAM(3), LPARAM(c3 as isize));
                SendMessageW(self.hwnd_list, LVM_SETCOLUMNWIDTH, WPARAM(4), LPARAM(c4 as isize));
                SendMessageW(self.hwnd_list, LVM_SETCOLUMNWIDTH, WPARAM(5), LPARAM(c5 as isize));
            }
        }
    }

    fn layout(&mut self) {
        if self.destroyed.get() {
            return;
        }
        let mut rc = RECT::default();
        unsafe {
            let _ = GetClientRect(self.hwnd_host, &mut rc);
        }
        let width = (rc.right - rc.left).max(160);
        let height = (rc.bottom - rc.top).max(160);
        let pad = self.px(10);
        let gap = self.px(6);
        let content_w = (width - pad * 2).max(100);
        let mut y = pad;

        unsafe {
            // 1. Clean Top Action Row (Password unlock OR Search bar — zero header banner or intro!)
            if self.needs_password {
                let row_h = self.px(28);
                let btn_w = self.px(66);
                let edit_w = (content_w - btn_w - gap).max(80);
                let _ = MoveWindow(self.hwnd_pw_edit, pad, y, edit_w, row_h, true);
                let _ = MoveWindow(self.hwnd_pw_btn, pad + edit_w + gap, y, btn_w, row_h, true);
                y += row_h + gap;
            } else if self.archive.is_some() {
                let row_h = self.px(28);
                let chk_w = self.px(50);
                let btn_w = self.px(52);
                let clr_w = self.px(50);
                let right_total = chk_w + btn_w + clr_w + gap * 3;
                let edit_w = (content_w - right_total).max(80);

                let mut x = pad;
                let _ = MoveWindow(self.hwnd_search_edit, x, y, edit_w, row_h, true);
                x += edit_w + gap;
                let _ = MoveWindow(self.hwnd_regex_chk, x, y, chk_w, row_h, true);
                x += chk_w + gap;
                let _ = MoveWindow(self.hwnd_search_btn, x, y, btn_w, row_h, true);
                x += btn_w + gap;
                let _ = MoveWindow(self.hwnd_clear_btn, x, y, clr_w, row_h, true);
                y += row_h + gap;
            }

            // 2. Compact subtle status line
            let status_h = self.px(18);
            let _ = MoveWindow(self.hwnd_status, pad, y, content_w, status_h, true);
            y += status_h + gap;

            // 3. Main Body: full-height ListView when preview hidden, or clean 56% / 44% split when text/image selected
            let avail_h = (height - y - pad).max(60);
            if self.archive.is_some() {
                if self.show_preview_box {
                    let list_h = ((avail_h as f32) * 0.54).round() as i32;
                    let preview_h = (avail_h - list_h - gap).max(40);
                    let prev_y = y + list_h + gap;
                    let _ = MoveWindow(self.hwnd_list, pad, y, content_w, list_h, true);
                    self.image_rect = RECT {
                        left: pad,
                        top: prev_y,
                        right: pad + content_w,
                        bottom: prev_y + preview_h,
                    };
                    if self.preview_image.is_none() {
                        let _ = MoveWindow(
                            self.hwnd_preview,
                            pad,
                            prev_y,
                            content_w,
                            preview_h,
                            true,
                        );
                    }
                } else {
                    self.image_rect = RECT::default();
                    let _ = MoveWindow(self.hwnd_list, pad, y, content_w, avail_h, true);
                }
                self.auto_fit_columns(content_w);
            }
        }
    }
}

fn preview_file_type_label(path: &str, is_text: bool, lang: PreviewLang) -> &'static str {
    if let Some(kind) = detect_rich_doc(path) {
        return match kind {
            RichDocKind::WordDocx => "Word",
            RichDocKind::ExcelXlsx => "Excel",
            RichDocKind::PowerPointPptx => "PPT",
            RichDocKind::Pdf => "PDF",
        };
    }
    if is_native_office_or_pdf(path) {
        let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
        return match ext.as_str() {
            "doc" | "wps" | "rtf" | "odt" => "Word",
            "xls" | "et" | "ods" => "Excel",
            "ppt" | "dps" | "odp" => "PPT",
            _ => lang.tr("文档", "文件", "Doc", "文書"),
        };
    }
    if is_image_file(path) {
        return lang.tr("图片", "圖片", "Image", "画像");
    }
    if is_text {
        lang.tr("文本", "文字", "Text", "テキスト")
    } else {
        lang.tr("二进制", "二進位", "Binary", "バイナリ")
    }
}

fn format_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut idx = 0;
    while v >= 1024.0 && idx < UNITS.len() - 1 {
        v /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{n} B")
    } else {
        format!("{v:.2} {}", UNITS[idx])
    }
}

#[repr(C)]
#[derive(Default)]
struct WinSystemTime {
    year: u16,
    month: u16,
    day_of_week: u16,
    day: u16,
    hour: u16,
    minute: u16,
    second: u16,
    milliseconds: u16,
}

#[link(name = "kernel32")]
extern "system" {
    fn FileTimeToSystemTime(lp_file_time: *const FILETIME, lp_system_time: *mut WinSystemTime) -> i32;
    fn SystemTimeToTzSpecificLocalTime(
        lp_time_zone_information: *const std::ffi::c_void,
        lp_universal_time: *const WinSystemTime,
        lp_local_time: *mut WinSystemTime,
    ) -> i32;
}

fn format_local_mtime(unix_secs: i64) -> String {
    if unix_secs <= 0 {
        return "—".to_string();
    }
    let Some(ticks_i128) = (unix_secs as i128)
        .checked_add(11_644_473_600i128)
        .and_then(|s| s.checked_mul(10_000_000i128))
    else {
        return "—".to_string();
    };
    if ticks_i128 < 0 || ticks_i128 > u64::MAX as i128 {
        return "—".to_string();
    }
    let ticks = ticks_i128 as u64;
    let utc_ft = FILETIME {
        dwLowDateTime: (ticks & 0xFFFF_FFFF) as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let mut utc_st = WinSystemTime::default();
    let mut local_st = WinSystemTime::default();
    unsafe {
        if FileTimeToSystemTime(&utc_ft, &mut utc_st) != 0
            && SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc_st, &mut local_st) != 0
        {
            return format!(
                "{:04}-{:02}-{:02} {:02}:{:02}",
                local_st.year, local_st.month, local_st.day, local_st.hour, local_st.minute
            );
        }
    }
    "—".to_string()
}

fn format_blake3_short(hash: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut s = String::with_capacity(15);
    for &b in &hash[..6] {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s.push('…');
    s
}

fn format_preview_extra_info(
    arc: &MizarArchive,
    entry: &mizar_format::FileEntry,
    is_solid: bool,
    lang: PreviewLang,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    parts.push(preview_file_type_label(&entry.path, entry.is_text, lang).to_string());
    let codecs = arc.file_codecs(entry);
    if !codecs.is_empty() {
        let names: Vec<&'static str> = codecs
            .into_iter()
            .map(|c| match c {
                Codec::Store => "Store",
                Codec::Lz4 => "LZ4",
                Codec::Zstd => "Zstd",
                Codec::Lzma2 => "LZMA2",
            })
            .collect();
        parts.push(names.join("+"));
    }
    if is_solid {
        parts.push("Solid".to_string());
    } else if entry.extents.len() > 1 {
        parts.push(format!("{} chunks", entry.extents.len()));
    }
    if arc.header().encryption_mode.is_encrypted() {
        parts.push("XChaCha20".to_string());
    }
    parts.join(" · ")
}
