use std::ffi::c_void;
use std::io::{Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Once;

use crate::ChunkError;

const SZ_OK: i32 = 0;
const SZ_ERROR_MEM: i32 = 2;

type MizarProgressFn = extern "C" fn(ctx: *mut c_void, delta_in: u64);
type MizarReadFn = extern "C" fn(ctx: *mut c_void, buf: *mut u8, size: *mut usize) -> i32;
type MizarWriteFn = extern "C" fn(ctx: *mut c_void, data: *const u8, size: usize) -> usize;

extern "C" {
    fn mizar_7z_init();
    fn mizar_7z_free(ptr: *mut u8);

    fn mizar_xz_encode(
        src: *const u8,
        src_len: usize,
        level: i32,
        dict_size: u32,
        fb: i32,
        algo: i32,
        num_threads: i32,
        use_bcj_x86: i32,
        progress_ctx: *mut c_void,
        progress_cb: Option<MizarProgressFn>,
        out_ptr: *mut *mut u8,
        out_len: *mut usize,
    ) -> i32;

    fn mizar_xz_decode(
        src: *const u8,
        src_len: usize,
        dst: *mut u8,
        expected_len: usize,
        max_mem_bytes: usize,
        actual_len_out: *mut usize,
    ) -> i32;

    fn mizar_lzma2_raw_encode(
        src: *const u8,
        src_len: usize,
        level: i32,
        dict_size: u32,
        num_threads: i32,
        prop_out: *mut u8,
        out_ptr: *mut *mut u8,
        out_len: *mut usize,
    ) -> i32;

    fn mizar_lzma2_raw_encode_stream(
        expected_in_size: u64,
        level: i32,
        dict_size: u32,
        num_threads: i32,
        in_ctx: *mut c_void,
        read_fn: MizarReadFn,
        out_ctx: *mut c_void,
        write_fn: MizarWriteFn,
        prop_out: *mut u8,
    ) -> i32;
}

static INIT_7Z: Once = Once::new();

#[inline]
pub fn ensure_initialized() {
    INIT_7Z.call_once(|| unsafe {
        mizar_7z_init();
    });
}

/// Returns true if this binary was compiled with 7-Zip's x86-64 hand-tuned ASM kernels
/// (`LzFindOpt.asm` + `LzmaDecOpt.asm`). Even when false, 7-Zip's runtime AVX2/SSE4.1/NEON
/// SIMD match-finder & multi-threaded `LzFindMt` are active!
pub const fn is_asm_accelerated() -> bool {
    cfg!(mizar_7z_asm)
}

struct OwnedCBuffer {
    ptr: *mut u8,
    len: usize,
}

impl OwnedCBuffer {
    fn into_vec(self) -> Vec<u8> {
        if self.ptr.is_null() || self.len == 0 {
            return Vec::new();
        }
        unsafe { std::slice::from_raw_parts(self.ptr, self.len).to_vec() }
    }
}

impl Drop for OwnedCBuffer {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                mizar_7z_free(self.ptr);
            }
            self.ptr = std::ptr::null_mut();
        }
    }
}

struct ProgressTrampoline<'a> {
    cb: &'a (dyn Fn(u64) + Sync),
}

extern "C" fn progress_trampoline_fn(ctx: *mut c_void, delta_in: u64) {
    if ctx.is_null() || delta_in == 0 {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let state = unsafe { &*(ctx as *const ProgressTrampoline<'_>) };
        (state.cb)(delta_in);
    }));
}

/// Encodes `raw` into a 100% standard XZ stream (`Check::None`, optional x86 BCJ filter + LZMA2)
/// using official 7-Zip 26.06 Public Domain `XzEnc` + `Lzma2Enc` + `LzFindMt` + AVX2/SSE4.1/ASM.
pub fn xz_encode_7z(
    raw: &[u8],
    level: i32,
    dict_size: u32,
    fb: i32,
    algo: i32,
    num_threads: i32,
    use_bcj_x86: bool,
    on_progress: Option<&(dyn Fn(u64) + Sync)>,
) -> Result<Vec<u8>, ChunkError> {
    ensure_initialized();

    let mut out_ptr: *mut u8 = std::ptr::null_mut();
    let mut out_len: usize = 0;

    let trampoline = on_progress.map(|cb| ProgressTrampoline { cb });
    let (ctx_ptr, cb_fn): (*mut c_void, Option<MizarProgressFn>) = match &trampoline {
        Some(t) => ((t as *const ProgressTrampoline<'_>) as *mut c_void, Some(progress_trampoline_fn)),
        None => (std::ptr::null_mut(), None),
    };

    let res = unsafe {
        mizar_xz_encode(
            raw.as_ptr(),
            raw.len(),
            level,
            dict_size,
            fb,
            algo,
            num_threads,
            if use_bcj_x86 { 1 } else { 0 },
            ctx_ptr,
            cb_fn,
            &mut out_ptr,
            &mut out_len,
        )
    };
    let guard = OwnedCBuffer {
        ptr: out_ptr,
        len: out_len,
    };
    if res != SZ_OK {
        return Err(ChunkError::CompressionFailed(format!(
            "7-Zip XZ encoder failed with code {res}"
        )));
    }
    Ok(guard.into_vec())
}

/// Zero-copy bounded XZ decoder using official 7-Zip 26.06 `XzUnpacker_CodeFull` (direct output
/// buffer, no duplicate dictionary allocation, strict `max_mem_bytes` & `expected_len` Zip-Bomb caps).
pub fn xz_decode_7z_bounded(
    comp: &[u8],
    expected_len: usize,
    max_mem_bytes: usize,
) -> Result<Vec<u8>, ChunkError> {
    ensure_initialized();

    let mut out = Vec::<u8>::with_capacity(expected_len);
    let mut actual_len: usize = 0;
    let src_ptr = if comp.is_empty() {
        std::ptr::null()
    } else {
        comp.as_ptr()
    };
    let dst_ptr = if expected_len == 0 {
        std::ptr::null_mut()
    } else {
        out.as_mut_ptr()
    };
    let res = unsafe {
        mizar_xz_decode(
            src_ptr,
            comp.len(),
            dst_ptr,
            expected_len,
            max_mem_bytes,
            &mut actual_len,
        )
    };
    if res == SZ_ERROR_MEM {
        return Err(ChunkError::DecompressionFailed(
            "7-Zip XZ decoder memory limit exceeded (zip-bomb guard)".into(),
        ));
    }
    if res != SZ_OK {
        if actual_len != expected_len {
            return Err(ChunkError::SizeMismatch {
                expected: expected_len,
                actual: actual_len,
            });
        }
        return Err(ChunkError::DecompressionFailed(format!(
            "7-Zip XZ decoder failed with code {res}"
        )));
    }
    if actual_len != expected_len {
        return Err(ChunkError::SizeMismatch {
            expected: expected_len,
            actual: actual_len,
        });
    }
    unsafe {
        out.set_len(actual_len);
    }
    Ok(out)
}

/// Raw multi-threaded LZMA2 encoder (returns `(lzma2_prop_byte, raw_lzma2_payload)`) for fast `.7z` packing.
pub fn lzma2_raw_encode_7z(
    raw: &[u8],
    level: i32,
    dict_size: u32,
    num_threads: i32,
) -> Result<(u8, Vec<u8>), ChunkError> {
    ensure_initialized();

    let mut prop: u8 = 0;
    let mut out_ptr: *mut u8 = std::ptr::null_mut();
    let mut out_len: usize = 0;

    let src_ptr = if raw.is_empty() {
        std::ptr::null()
    } else {
        raw.as_ptr()
    };
    let res = unsafe {
        mizar_lzma2_raw_encode(
            src_ptr,
            raw.len(),
            level,
            dict_size,
            num_threads,
            &mut prop,
            &mut out_ptr,
            &mut out_len,
        )
    };
    let guard = OwnedCBuffer {
        ptr: out_ptr,
        len: out_len,
    };
    if res != SZ_OK {
        return Err(ChunkError::CompressionFailed(format!(
            "7-Zip raw LZMA2 encoder failed with code {res}"
        )));
    }
    Ok((prop, guard.into_vec()))
}

struct StreamReadCtx<'a, R: Read> {
    reader: &'a mut R,
    bytes_read: u64,
    err: Option<std::io::Error>,
}

struct StreamWriteCtx<'a, W: Write> {
    writer: &'a mut W,
    bytes_written: u64,
    err: Option<std::io::Error>,
}

extern "C" fn stream_read_trampoline<R: Read>(
    ctx: *mut c_void,
    buf: *mut u8,
    size: *mut usize,
) -> i32 {
    if ctx.is_null() || size.is_null() {
        return -1;
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        let state = unsafe { &mut *(ctx as *mut StreamReadCtx<'_, R>) };
        let req = unsafe { *size };
        if req == 0 {
            return 0;
        }
        if buf.is_null() {
            return -1;
        }
        let slice = unsafe { std::slice::from_raw_parts_mut(buf, req) };
        loop {
            match state.reader.read(slice) {
                Ok(n) => {
                    unsafe { *size = n };
                    state.bytes_read = state.bytes_read.saturating_add(n as u64);
                    return 0;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    state.err = Some(e);
                    unsafe { *size = 0 };
                    return -1;
                }
            }
        }
    }));
    res.unwrap_or(-1)
}

extern "C" fn stream_write_trampoline<W: Write>(
    ctx: *mut c_void,
    data: *const u8,
    size: usize,
) -> usize {
    if ctx.is_null() || size == 0 {
        return 0;
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        if data.is_null() {
            return 0;
        }
        let state = unsafe { &mut *(ctx as *mut StreamWriteCtx<'_, W>) };
        let slice = unsafe { std::slice::from_raw_parts(data, size) };
        match state.writer.write_all(slice) {
            Ok(()) => {
                state.bytes_written = state.bytes_written.saturating_add(size as u64);
                size
            }
            Err(e) => {
                state.err = Some(e);
                0
            }
        }
    }));
    res.unwrap_or(0)
}

/// True disk-to-disk streaming multi-threaded raw LZMA2 encoder for huge `.7z` files (> 128 MiB).
/// Never loads the whole input or output into RAM; returns `(lzma2_prop_byte, bytes_read, bytes_written)`.
pub fn lzma2_raw_encode_stream_7z<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    expected_in_size: u64,
    level: i32,
    dict_size: u32,
    num_threads: i32,
) -> Result<(u8, u64, u64), ChunkError> {
    ensure_initialized();

    let mut prop: u8 = 0;
    let mut rctx = StreamReadCtx {
        reader,
        bytes_read: 0,
        err: None,
    };
    let mut wctx = StreamWriteCtx {
        writer,
        bytes_written: 0,
        err: None,
    };

    let res = unsafe {
        mizar_lzma2_raw_encode_stream(
            expected_in_size,
            level,
            dict_size,
            num_threads,
            (&mut rctx as *mut StreamReadCtx<'_, R>) as *mut c_void,
            stream_read_trampoline::<R>,
            (&mut wctx as *mut StreamWriteCtx<'_, W>) as *mut c_void,
            stream_write_trampoline::<W>,
            &mut prop,
        )
    };

    if let Some(e) = rctx.err {
        return Err(ChunkError::CompressionFailed(format!(
            "streaming LZMA2 read error: {e}"
        )));
    }
    if let Some(e) = wctx.err {
        return Err(ChunkError::CompressionFailed(format!(
            "streaming LZMA2 write error: {e}"
        )));
    }
    if res != SZ_OK {
        return Err(ChunkError::CompressionFailed(format!(
            "7-Zip streaming LZMA2 encoder failed with code {res}"
        )));
    }
    Ok((prop, rctx.bytes_read, wctx.bytes_written))
}
