use std::ffi::{c_void, OsString};
use std::os::windows::ffi::OsStringExt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use windows::core::{implement, IUnknown, Interface, GUID, HRESULT, PCWSTR};
use windows::Win32::Foundation::{
    BOOL, CLASS_E_CLASSNOTAVAILABLE, CLASS_E_NOAGGREGATION, COLORREF, E_FAIL, E_INVALIDARG,
    E_NOTIMPL, E_POINTER, HINSTANCE, HWND, RECT, S_FALSE, S_OK,
};
use windows::Win32::Graphics::Gdi::LOGFONTW;
use windows::Win32::System::Com::{
    IClassFactory, IClassFactory_Impl, IStream,
};
use windows::Win32::System::LibraryLoader::GetModuleFileNameW;
use windows::Win32::System::Ole::{
    IObjectWithSite, IObjectWithSite_Impl, IOleWindow, IOleWindow_Impl,
};
use windows::Win32::System::SystemServices::DLL_PROCESS_ATTACH;
use windows::Win32::UI::Input::KeyboardAndMouse::{GetFocus, GetKeyState, VK_MENU, VK_TAB};
use windows::Win32::UI::Shell::PropertiesSystem::{
    IInitializeWithFile, IInitializeWithFile_Impl, IInitializeWithStream,
    IInitializeWithStream_Impl,
};
use windows::Win32::UI::Shell::{
    IPreviewHandler, IPreviewHandlerFrame, IPreviewHandlerVisuals, IPreviewHandlerVisuals_Impl,
    IPreviewHandler_Impl,
};
use windows::Win32::UI::WindowsAndMessaging::{GetClientRect, MSG, WM_KEYDOWN, WM_SYSKEYDOWN};

use crate::register::win::{register_current_user, unregister_current_user, CLSID_MIZAR_PREVIEW};
use crate::stream_reader::ComStreamReader;
use crate::ui::{
    create_preview_window, destroy_preview_window, focus_preview_window, resize_preview_window,
    ArchiveSource,
};

static DLL_REF_COUNT: AtomicUsize = AtomicUsize::new(0);
static DLL_HINSTANCE: AtomicUsize = AtomicUsize::new(0);

fn dll_instance() -> HINSTANCE {
    HINSTANCE(DLL_HINSTANCE.load(Ordering::Relaxed) as *mut c_void)
}

#[derive(Default)]
struct HandlerInner {
    parent_hwnd: HWND,
    preview_hwnd: HWND,
    rect: RECT,
    source: Option<ArchiveSource>,
    site: Option<IUnknown>,
}

// SAFETY: `MizarPreviewHandler` is registered with `ThreadingModel = Apartment` (STA)
// and accessed through its internal Mutex.
unsafe impl Send for HandlerInner {}

#[implement(
    IPreviewHandler,
    IPreviewHandlerVisuals,
    IInitializeWithStream,
    IInitializeWithFile,
    IOleWindow,
    IObjectWithSite
)]
struct MizarPreviewHandler {
    inner: Mutex<HandlerInner>,
}

fn dec_dll_ref_count() {
    let mut cur = DLL_REF_COUNT.load(Ordering::Acquire);
    while cur > 0 {
        match DLL_REF_COUNT.compare_exchange_weak(
            cur,
            cur - 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => break,
            Err(next) => cur = next,
        }
    }
}

impl MizarPreviewHandler {
    fn new() -> Self {
        DLL_REF_COUNT.fetch_add(1, Ordering::AcqRel);
        Self {
            inner: Mutex::new(HandlerInner::default()),
        }
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, HandlerInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn ffi_guard<T>(f: impl FnOnce() -> windows::core::Result<T>) -> windows::core::Result<T> {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(res) => res,
        Err(_) => Err(E_FAIL.into()),
    }
}

impl Drop for MizarPreviewHandler {
    fn drop(&mut self) {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let (old_hwnd, old_source, old_site) = {
                let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                let h = inner.preview_hwnd;
                inner.preview_hwnd = HWND::default();
                (h, inner.source.take(), inner.site.take())
            };
            drop(old_source);
            drop(old_site);
            if !old_hwnd.0.is_null() {
                unsafe { destroy_preview_window(old_hwnd) };
            }
        }));
        dec_dll_ref_count();
    }
}

impl IInitializeWithStream_Impl for MizarPreviewHandler_Impl {
    fn Initialize(&self, pstream: Option<&IStream>, _grfmode: u32) -> windows::core::Result<()> {
        ffi_guard(|| {
            let Some(stream) = pstream else {
                return Err(E_INVALIDARG.into());
            };
            let reader = ComStreamReader::new(stream.clone())
                .map_err(|_| windows::core::Error::from(E_FAIL))?;
            let old_source = {
                let mut inner = self.lock_inner();
                inner.source.replace(ArchiveSource::Reader(Arc::new(reader)))
            };
            drop(old_source);
            Ok(())
        })
    }
}

impl IInitializeWithFile_Impl for MizarPreviewHandler_Impl {
    fn Initialize(&self, pszfilepath: &PCWSTR, _grfmode: u32) -> windows::core::Result<()> {
        ffi_guard(|| {
            if pszfilepath.is_null() {
                return Err(E_INVALIDARG.into());
            }
            let wide = unsafe { pszfilepath.as_wide() };
            let path = PathBuf::from(OsString::from_wide(wide));
            let old_source = {
                let mut inner = self.lock_inner();
                inner.source.replace(ArchiveSource::File(path))
            };
            drop(old_source);
            Ok(())
        })
    }
}

impl IPreviewHandler_Impl for MizarPreviewHandler_Impl {
    fn SetWindow(&self, hwnd: HWND, prc: *const RECT) -> windows::core::Result<()> {
        ffi_guard(|| {
            if prc.is_null() {
                return Err(E_INVALIDARG.into());
            }
            let rect = unsafe { *prc };
            let preview_hwnd = {
                let mut inner = self.lock_inner();
                inner.parent_hwnd = hwnd;
                inner.rect = rect;
                inner.preview_hwnd
            };
            if !preview_hwnd.0.is_null() {
                unsafe {
                    let _ = windows::Win32::UI::WindowsAndMessaging::SetParent(preview_hwnd, hwnd);
                    resize_preview_window(preview_hwnd, rect);
                }
            }
            Ok(())
        })
    }

    fn SetRect(&self, prc: *const RECT) -> windows::core::Result<()> {
        ffi_guard(|| {
            if prc.is_null() {
                return Err(E_INVALIDARG.into());
            }
            let rect = unsafe { *prc };
            let preview_hwnd = {
                let mut inner = self.lock_inner();
                inner.rect = rect;
                inner.preview_hwnd
            };
            if !preview_hwnd.0.is_null() {
                unsafe { resize_preview_window(preview_hwnd, rect) };
            }
            Ok(())
        })
    }

    fn DoPreview(&self) -> windows::core::Result<()> {
        ffi_guard(|| {
            let (old_hwnd, source, parent, stored_rect) = {
                let mut inner = self.lock_inner();
                let Some(source) = inner.source.clone() else {
                    return Err(E_FAIL.into());
                };
                let parent = inner.parent_hwnd;
                if parent.0.is_null() {
                    return Err(E_FAIL.into());
                }
                let old = inner.preview_hwnd;
                inner.preview_hwnd = HWND::default();
                (old, source, parent, inner.rect)
            };
            if !old_hwnd.0.is_null() {
                unsafe { destroy_preview_window(old_hwnd) };
            }
            let rect = if stored_rect.right <= stored_rect.left
                || stored_rect.bottom <= stored_rect.top
            {
                let mut cr = RECT::default();
                unsafe {
                    let _ = GetClientRect(parent, &mut cr);
                }
                cr
            } else {
                stored_rect
            };
            let preview_hwnd =
                unsafe { create_preview_window(dll_instance(), parent, rect, source) }
                    .map_err(|_| windows::core::Error::from(E_FAIL))?;
            let displaced = {
                let mut inner = self.lock_inner();
                if inner.source.is_none() {
                    // Concurrent Unload occurred while creating the window; tear it down safely.
                    Some(preview_hwnd)
                } else {
                    let prev = inner.preview_hwnd;
                    inner.preview_hwnd = preview_hwnd;
                    if !prev.0.is_null() { Some(prev) } else { None }
                }
            };
            if let Some(h) = displaced {
                unsafe { destroy_preview_window(h) };
            }
            Ok(())
        })
    }

    fn Unload(&self) -> windows::core::Result<()> {
        ffi_guard(|| {
            let (old_hwnd, old_source) = {
                let mut inner = self.lock_inner();
                let old = inner.preview_hwnd;
                inner.preview_hwnd = HWND::default();
                (old, inner.source.take())
            };
            drop(old_source);
            if !old_hwnd.0.is_null() {
                unsafe { destroy_preview_window(old_hwnd) };
            }
            Ok(())
        })
    }

    fn SetFocus(&self) -> windows::core::Result<()> {
        ffi_guard(|| {
            let preview_hwnd = {
                let inner = self.lock_inner();
                inner.preview_hwnd
            };
            if !preview_hwnd.0.is_null() {
                unsafe { focus_preview_window(preview_hwnd) };
            }
            Ok(())
        })
    }

    fn QueryFocus(&self) -> windows::core::Result<HWND> {
        ffi_guard(|| Ok(unsafe { GetFocus() }))
    }

    fn TranslateAccelerator(&self, pmsg: *const MSG) -> windows::core::Result<()> {
        ffi_guard(|| {
            if pmsg.is_null() {
                return Err(E_INVALIDARG.into());
            }
            let msg = unsafe { *pmsg };
            let (preview_hwnd, site) = {
                let inner = self.lock_inner();
                (inner.preview_hwnd, inner.site.clone())
            };
            // NEVER call TranslateMessage/DispatchMessageW here — prevhost.exe already dispatches
            // normal messages when TranslateAccelerator returns S_FALSE! Calling them here doubles every key.
            let focused = unsafe { GetFocus() };
            let in_edit = !preview_hwnd.0.is_null()
                && unsafe { crate::ui::is_text_input_hwnd(preview_hwnd, focused) };
            let alt_down = unsafe { (GetKeyState(VK_MENU.0 as i32) as u16 & 0x8000) != 0 };
            if in_edit && msg.message == WM_KEYDOWN && msg.wParam.0 != VK_TAB.0 as usize && !alt_down {
                return Err(S_FALSE.into());
            }
            if msg.message != WM_SYSKEYDOWN && in_edit && msg.message != WM_KEYDOWN {
                return Err(S_FALSE.into());
            }
            if let Some(ref site) = site {
                if let Ok(frame) = site.cast::<IPreviewHandlerFrame>() {
                    return unsafe { frame.TranslateAccelerator(&msg) };
                }
            }
            Err(S_FALSE.into())
        })
    }
}

impl IPreviewHandlerVisuals_Impl for MizarPreviewHandler_Impl {
    fn SetBackgroundColor(&self, _color: COLORREF) -> windows::core::Result<()> {
        Ok(())
    }

    fn SetFont(&self, _plf: *const LOGFONTW) -> windows::core::Result<()> {
        Ok(())
    }

    fn SetTextColor(&self, _color: COLORREF) -> windows::core::Result<()> {
        Ok(())
    }
}

impl IOleWindow_Impl for MizarPreviewHandler_Impl {
    fn GetWindow(&self) -> windows::core::Result<HWND> {
        ffi_guard(|| {
            let inner = self.lock_inner();
            Ok(inner.parent_hwnd)
        })
    }

    fn ContextSensitiveHelp(&self, _fentermode: BOOL) -> windows::core::Result<()> {
        Err(E_NOTIMPL.into())
    }
}

impl IObjectWithSite_Impl for MizarPreviewHandler_Impl {
    fn SetSite(&self, punksite: Option<&IUnknown>) -> windows::core::Result<()> {
        ffi_guard(|| {
            let new_site = punksite.cloned();
            let old_site = {
                let mut inner = self.lock_inner();
                std::mem::replace(&mut inner.site, new_site)
            };
            drop(old_site);
            Ok(())
        })
    }

    fn GetSite(&self, riid: *const GUID, ppvsite: *mut *mut c_void) -> windows::core::Result<()> {
        ffi_guard(|| {
            if ppvsite.is_null() || riid.is_null() {
                return Err(E_POINTER.into());
            }
            let site = {
                let inner = self.lock_inner();
                inner.site.clone()
            };
            if let Some(site) = site {
                let hr = unsafe { site.query(&*riid, ppvsite) };
                hr.ok()
            } else {
                unsafe { *ppvsite = std::ptr::null_mut() };
                Err(E_FAIL.into())
            }
        })
    }
}

#[implement(IClassFactory)]
struct MizarClassFactory;

impl MizarClassFactory {
    fn new() -> Self {
        DLL_REF_COUNT.fetch_add(1, Ordering::AcqRel);
        Self
    }
}

impl Drop for MizarClassFactory {
    fn drop(&mut self) {
        dec_dll_ref_count();
    }
}

impl IClassFactory_Impl for MizarClassFactory_Impl {
    fn CreateInstance(
        &self,
        punkouter: Option<&IUnknown>,
        riid: *const GUID,
        ppvobject: *mut *mut c_void,
    ) -> windows::core::Result<()> {
        ffi_guard(|| {
            if ppvobject.is_null() || riid.is_null() {
                return Err(E_POINTER.into());
            }
            unsafe { *ppvobject = std::ptr::null_mut() };
            if punkouter.is_some() {
                return Err(CLASS_E_NOAGGREGATION.into());
            }
            let handler: IUnknown = MizarPreviewHandler::new().into();
            let hr = unsafe { handler.query(&*riid, ppvobject) };
            hr.ok()
        })
    }

    fn LockServer(&self, flock: BOOL) -> windows::core::Result<()> {
        if flock.as_bool() {
            DLL_REF_COUNT.fetch_add(1, Ordering::AcqRel);
        } else {
            dec_dll_ref_count();
        }
        Ok(())
    }
}

#[no_mangle]
pub extern "system" fn DllMain(hinst: HINSTANCE, reason: u32, _reserved: *mut c_void) -> BOOL {
    if reason == DLL_PROCESS_ATTACH {
        DLL_HINSTANCE.store(hinst.0 as usize, Ordering::Relaxed);
    }
    BOOL(1)
}

#[no_mangle]
pub unsafe extern "system" fn DllGetClassObject(
    rclsid: *const GUID,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    catch_unwind(AssertUnwindSafe(|| {
        if ppv.is_null() || rclsid.is_null() || riid.is_null() {
            return E_POINTER;
        }
        *ppv = std::ptr::null_mut();
        if *rclsid != CLSID_MIZAR_PREVIEW {
            return CLASS_E_CLASSNOTAVAILABLE;
        }
        let factory: IClassFactory = MizarClassFactory::new().into();
        factory.query(&*riid, ppv)
    }))
    .unwrap_or(E_FAIL)
}

#[no_mangle]
pub extern "system" fn DllCanUnloadNow() -> HRESULT {
    if DLL_REF_COUNT.load(Ordering::Acquire) == 0 {
        S_OK
    } else {
        S_FALSE
    }
}

#[no_mangle]
pub unsafe extern "system" fn DllRegisterServer() -> HRESULT {
    catch_unwind(AssertUnwindSafe(|| {
        let mut cap = 1024usize;
        let dll_path = loop {
            let mut buf = vec![0u16; cap];
            let len = GetModuleFileNameW(dll_instance(), &mut buf) as usize;
            if len == 0 {
                return E_FAIL;
            }
            if len < cap {
                break PathBuf::from(OsString::from_wide(&buf[..len]));
            }
            if cap >= 32_768 {
                return E_FAIL;
            }
            cap *= 2;
        };
        let gui_path = dll_path.parent().map(|p| p.join("mizar-gui.exe"));
        match register_current_user(&dll_path, gui_path.as_deref()) {
            Ok(()) => S_OK,
            Err(_) => E_FAIL,
        }
    }))
    .unwrap_or(E_FAIL)
}

#[no_mangle]
pub extern "system" fn DllUnregisterServer() -> HRESULT {
    catch_unwind(AssertUnwindSafe(|| match unregister_current_user() {
        Ok(()) => S_OK,
        Err(_) => E_FAIL,
    }))
    .unwrap_or(E_FAIL)
}
