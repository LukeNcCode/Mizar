/* mizar_lzma_bridge.c -- Memory-safe, zero-copy FFI bridge to 7-Zip 26.06 Public Domain LZMA2/XZ kernel */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "7zCrc.h"
#include "Alloc.h"
#include "CpuArch.h"
#include "LzFind.h"
#include "Lzma2Enc.h"
#include "Sha256.h"
#include "Xz.h"
#include "XzCrc64.h"
#include "XzEnc.h"

/* LzFindPrepare is defined in LzFind.c (enables runtime AVX2 / SSE4.1 / NEON match-finder normalization) */
extern void LzFindPrepare(void);

void mizar_7z_init(void) {
    CrcGenerateTable();
    Crc64GenerateTable();
    Sha256Prepare();
    LzFindPrepare();
}

void mizar_7z_free(uint8_t *ptr) {
    if (ptr != NULL) {
        free(ptr);
    }
}

/* ---------- Bounded Memory Allocator (Zip-Bomb Guard) ---------- */

typedef struct {
    ISzAlloc vt;
    size_t used;
    size_t limit;
} CMizarBoundedAlloc;

static void *MizarBounded_Alloc(ISzAllocPtr pp, size_t size) {
    CMizarBoundedAlloc *a = Z7_CONTAINER_FROM_VTBL(pp, CMizarBoundedAlloc, vt);
    if (size == 0) {
        return NULL;
    }
    if (size > a->limit || a->used > a->limit - size) {
        return NULL;
    }
    size_t total = size + 16;
    if (total < size) {
        return NULL;
    }
    uint8_t *raw = (uint8_t *)malloc(total);
    if (!raw) {
        return NULL;
    }
    *((size_t *)(void *)raw) = size;
    a->used += size;
    return raw + 16;
}

static void MizarBounded_Free(ISzAllocPtr pp, void *address) {
    CMizarBoundedAlloc *a = Z7_CONTAINER_FROM_VTBL(pp, CMizarBoundedAlloc, vt);
    if (!address) {
        return;
    }
    uint8_t *raw = ((uint8_t *)address) - 16;
    size_t size = *((size_t *)(void *)raw);
    if (a->used >= size) {
        a->used -= size;
    } else {
        a->used = 0;
    }
    free(raw);
}

/* ---------- In-Memory Stream Wrappers ---------- */

typedef struct {
    ISeqInStream vt;
    const uint8_t *data;
    size_t len;
    size_t pos;
} CMizarMemInStream;

static SRes MizarMemIn_Read(ISeqInStreamPtr pp, void *buf, size_t *size) {
    CMizarMemInStream *s = Z7_CONTAINER_FROM_VTBL(pp, CMizarMemInStream, vt);
    size_t rem = s->len - s->pos;
    size_t n = (*size < rem) ? *size : rem;
    if (n > 0) {
        memcpy(buf, s->data + s->pos, n);
        s->pos += n;
    }
    *size = n;
    return SZ_OK;
}

typedef struct {
    ISeqOutStream vt;
    uint8_t *buf;
    size_t len;
    size_t cap;
    int oom;
} CMizarVecOutStream;

static size_t MizarVecOut_Write(ISeqOutStreamPtr pp, const void *data, size_t size) {
    CMizarVecOutStream *s = Z7_CONTAINER_FROM_VTBL(pp, CMizarVecOutStream, vt);
    if (size == 0) {
        return 0;
    }
    if (s->len + size < s->len) {
        s->oom = 1;
        return 0;
    }
    if (s->len + size > s->cap) {
        size_t new_cap = (s->cap == 0) ? 65536 : s->cap;
        while (new_cap < s->len + size) {
            if (new_cap > ((size_t)-1) / 2) {
                new_cap = s->len + size;
                break;
            }
            new_cap *= 2;
        }
        uint8_t *nb = (uint8_t *)realloc(s->buf, new_cap);
        if (!nb) {
            s->oom = 1;
            return 0;
        }
        s->buf = nb;
        s->cap = new_cap;
    }
    memcpy(s->buf + s->len, data, size);
    s->len += size;
    return size;
}

typedef void (*MizarProgressFn)(void *ctx, uint64_t delta_in);

typedef struct {
    ICompressProgress vt;
    void *ctx;
    MizarProgressFn cb;
    uint64_t last_in;
} CMizarProgress;

static SRes MizarProgress_OnProgress(ICompressProgressPtr pp, UInt64 inSize, UInt64 outSize) {
    CMizarProgress *p = Z7_CONTAINER_FROM_VTBL(pp, CMizarProgress, vt);
    (void)outSize;
    if (p->cb && inSize != (UInt64)(Int64)-1 && inSize > p->last_in) {
        uint64_t delta = (uint64_t)(inSize - p->last_in);
        if (delta >= (256 * 1024)) {
            p->last_in = (uint64_t)inSize;
            p->cb(p->ctx, delta);
        }
    }
    return SZ_OK;
}

/* ---------- XZ Encode (100% standard XZ stream with Check::None + optional x86 BCJ + LZMA2) ---------- */

int mizar_xz_encode(
    const uint8_t *src,
    size_t src_len,
    int level,
    uint32_t dict_size,
    int fb,
    int algo,
    int num_threads,
    int use_bcj_x86,
    void *progress_ctx,
    MizarProgressFn progress_cb,
    uint8_t **out_ptr,
    size_t *out_len
) {
    if (!out_ptr || !out_len) {
        return SZ_ERROR_PARAM;
    }
    *out_ptr = NULL;
    *out_len = 0;

    CMizarVecOutStream out_stream;
    out_stream.vt.Write = MizarVecOut_Write;
    out_stream.cap = (src_len / 2) + 4096;
    if (out_stream.cap < 4096) out_stream.cap = 4096;
    out_stream.buf = (uint8_t *)malloc(out_stream.cap);
    if (!out_stream.buf) {
        return SZ_ERROR_MEM;
    }
    out_stream.len = 0;
    out_stream.oom = 0;

    if (src_len == 0) {
        SRes r = Xz_EncodeEmpty(&out_stream.vt);
        if (r != SZ_OK || out_stream.oom) {
            free(out_stream.buf);
            return out_stream.oom ? SZ_ERROR_MEM : (int)r;
        }
        *out_ptr = out_stream.buf;
        *out_len = out_stream.len;
        return SZ_OK;
    }

    CMizarMemInStream in_stream;
    in_stream.vt.Read = MizarMemIn_Read;
    in_stream.data = src;
    in_stream.len = src_len;
    in_stream.pos = 0;

    CXzProps props;
    XzProps_Init(&props);
    props.checkId = XZ_CHECK_NO;
    props.reduceSize = (UInt64)src_len;

    props.lzma2Props.lzmaProps.level = level;
    if (dict_size > 0) {
        props.lzma2Props.lzmaProps.dictSize = dict_size;
    }
    if (fb > 0) {
        props.lzma2Props.lzmaProps.fb = fb;
    }
    if (algo >= 0) {
        props.lzma2Props.lzmaProps.algo = algo;
    }
    props.lzma2Props.lzmaProps.reduceSize = (UInt64)src_len;

    int lz_threads = (num_threads >= 2) ? 2 : 1;
    props.lzma2Props.lzmaProps.numThreads = lz_threads;
    props.lzma2Props.blockSize = LZMA2_ENC_PROPS_BLOCK_SIZE_SOLID;
    props.lzma2Props.numBlockThreads_Max = 1;
    props.lzma2Props.numBlockThreads_Reduced = 1;
    props.lzma2Props.numTotalThreads = lz_threads;

    props.blockSize = XZ_PROPS_BLOCK_SIZE_SOLID;
    props.numBlockThreads_Max = 1;
    props.numBlockThreads_Reduced = 1;
    props.numTotalThreads = lz_threads;

    if (use_bcj_x86) {
        props.filterProps.id = XZ_ID_X86;
    }

    CMizarProgress prog;
    prog.vt.Progress = MizarProgress_OnProgress;
    prog.ctx = progress_ctx;
    prog.cb = progress_cb;
    prog.last_in = 0;

    CXzEncHandle enc = XzEnc_Create(&g_Alloc, &g_BigAlloc);
    if (!enc) {
        free(out_stream.buf);
        return SZ_ERROR_MEM;
    }
    SRes res = XzEnc_SetProps(enc, &props);
    if (res == SZ_OK) {
        XzEnc_SetDataSize(enc, (UInt64)src_len);
        res = XzEnc_Encode(
            enc,
            &out_stream.vt,
            &in_stream.vt,
            progress_cb ? &prog.vt : NULL
        );
    }
    XzEnc_Destroy(enc);

    if (res != SZ_OK || out_stream.oom) {
        free(out_stream.buf);
        return out_stream.oom ? SZ_ERROR_MEM : (int)res;
    }

    if (progress_cb && (uint64_t)src_len > prog.last_in) {
        progress_cb(progress_ctx, (uint64_t)src_len - prog.last_in);
    }

    *out_ptr = out_stream.buf;
    *out_len = out_stream.len;
    return SZ_OK;
}

/* ---------- XZ Zero-Copy Bounded Decode (Direct Output Buffer + 128 MiB Alloc Cap) ---------- */

int mizar_xz_decode(
    const uint8_t *src,
    size_t src_len,
    uint8_t *dst,
    size_t expected_len,
    size_t max_mem_bytes,
    size_t *actual_len_out
) {
    if (!actual_len_out || (src_len > 0 && !src) || (expected_len > 0 && !dst)) {
        return SZ_ERROR_PARAM;
    }
    if (src_len == 0) {
        *actual_len_out = 0;
        return SZ_ERROR_DATA;
    }
    *actual_len_out = 0;

    CMizarBoundedAlloc alloc;
    alloc.vt.Alloc = MizarBounded_Alloc;
    alloc.vt.Free = MizarBounded_Free;
    alloc.used = 0;
    alloc.limit = max_mem_bytes;

    CXzUnpacker dec;
    XzUnpacker_Construct(&dec, &alloc.vt);

    uint8_t dummy[1];
    uint8_t *target_buf = (expected_len == 0) ? dummy : dst;
    SizeT dest_len = expected_len;
    SizeT in_len = src_len;
    ECoderStatus status = CODER_STATUS_NOT_SPECIFIED;

    SRes res = XzUnpacker_CodeFull(
        &dec,
        target_buf,
        &dest_len,
        src,
        &in_len,
        CODER_FINISH_END,
        &status
    );
    BoolInt finished = XzUnpacker_IsStreamWasFinished(&dec);
    XzUnpacker_Free(&dec);

    *actual_len_out = (size_t)dest_len;
    if (res != SZ_OK) {
        return (int)res;
    }
    if (!finished || in_len != src_len) {
        /* Stream either did not finish (truncated or tried to expand past expected_len!) or has trailing data */
        return SZ_ERROR_DATA;
    }
    return SZ_OK;
}

/* ---------- Raw Multi-Threaded LZMA2 Encode (for fast native .7z packing in Step 4!) ---------- */

int mizar_lzma2_raw_encode(
    const uint8_t *src,
    size_t src_len,
    int level,
    uint32_t dict_size,
    int num_threads,
    uint8_t *prop_out,
    uint8_t **out_ptr,
    size_t *out_len
) {
    if (!prop_out || !out_ptr || !out_len || (src_len > 0 && !src)) {
        return SZ_ERROR_PARAM;
    }
    *out_ptr = NULL;
    *out_len = 0;

    static const uint8_t empty_dummy[1] = {0};
    const uint8_t *safe_src = (src_len == 0) ? empty_dummy : src;

    CMizarVecOutStream out_stream;
    out_stream.vt.Write = MizarVecOut_Write;
    out_stream.cap = (src_len / 2) + 4096;
    if (out_stream.cap < 4096) out_stream.cap = 4096;
    out_stream.buf = (uint8_t *)malloc(out_stream.cap);
    if (!out_stream.buf) {
        return SZ_ERROR_MEM;
    }
    out_stream.len = 0;
    out_stream.oom = 0;

    CLzma2EncProps props;
    Lzma2EncProps_Init(&props);
    props.lzmaProps.level = level;
    if (dict_size > 0) {
        props.lzmaProps.dictSize = dict_size;
    }
    props.lzmaProps.reduceSize = (UInt64)src_len;
    props.numTotalThreads = (num_threads > 0) ? num_threads : 2;
    /* Let Lzma2EncProps_Normalize pick optimal multi-threaded block size when num_threads > 2! */
    props.blockSize = (num_threads > 2) ? LZMA2_ENC_PROPS_BLOCK_SIZE_AUTO : LZMA2_ENC_PROPS_BLOCK_SIZE_SOLID;
    Lzma2EncProps_Normalize(&props);

    CLzma2EncHandle enc = Lzma2Enc_Create(&g_Alloc, &g_BigAlloc);
    if (!enc) {
        free(out_stream.buf);
        return SZ_ERROR_MEM;
    }
    SRes res = Lzma2Enc_SetProps(enc, &props);
    if (res == SZ_OK) {
        *prop_out = Lzma2Enc_WriteProperties(enc);
        Lzma2Enc_SetDataSize(enc, (UInt64)src_len);
        res = Lzma2Enc_Encode2(
            enc,
            &out_stream.vt,
            NULL,
            NULL,
            NULL,
            safe_src,
            src_len,
            NULL
        );
    }
    Lzma2Enc_Destroy(enc);

    if (res != SZ_OK || out_stream.oom) {
        free(out_stream.buf);
        return out_stream.oom ? SZ_ERROR_MEM : (int)res;
    }

    *out_ptr = out_stream.buf;
    *out_len = out_stream.len;
    return SZ_OK;
}

/* ---------- Streaming Multi-Threaded Raw LZMA2 Encode (Disk-to-Disk for Huge .7z Files) ---------- */

typedef int (*MizarReadFn)(void *ctx, uint8_t *buf, size_t *size);
typedef size_t (*MizarWriteFn)(void *ctx, const uint8_t *data, size_t size);

typedef struct {
    ISeqInStream vt;
    void *ctx;
    MizarReadFn read_fn;
} CMizarCbInStream;

static SRes MizarCbIn_Read(ISeqInStreamPtr pp, void *buf, size_t *size) {
    CMizarCbInStream *s = Z7_CONTAINER_FROM_VTBL(pp, CMizarCbInStream, vt);
    int rc = s->read_fn(s->ctx, (uint8_t *)buf, size);
    return (rc == 0) ? SZ_OK : SZ_ERROR_READ;
}

typedef struct {
    ISeqOutStream vt;
    void *ctx;
    MizarWriteFn write_fn;
    int write_err;
} CMizarCbOutStream;

static size_t MizarCbOut_Write(ISeqOutStreamPtr pp, const void *data, size_t size) {
    CMizarCbOutStream *s = Z7_CONTAINER_FROM_VTBL(pp, CMizarCbOutStream, vt);
    if (size == 0) {
        return 0;
    }
    size_t written = s->write_fn(s->ctx, (const uint8_t *)data, size);
    if (written != size) {
        s->write_err = 1;
    }
    return written;
}

int mizar_lzma2_raw_encode_stream(
    uint64_t expected_in_size,
    int level,
    uint32_t dict_size,
    int num_threads,
    void *in_ctx,
    MizarReadFn read_fn,
    void *out_ctx,
    MizarWriteFn write_fn,
    uint8_t *prop_out
) {
    if (!read_fn || !write_fn || !prop_out) {
        return SZ_ERROR_PARAM;
    }

    CMizarCbInStream in_stream;
    in_stream.vt.Read = MizarCbIn_Read;
    in_stream.ctx = in_ctx;
    in_stream.read_fn = read_fn;

    CMizarCbOutStream out_stream;
    out_stream.vt.Write = MizarCbOut_Write;
    out_stream.ctx = out_ctx;
    out_stream.write_fn = write_fn;
    out_stream.write_err = 0;

    CLzma2EncProps props;
    Lzma2EncProps_Init(&props);
    props.lzmaProps.level = level;
    if (dict_size > 0) {
        props.lzmaProps.dictSize = dict_size;
    }
    if (expected_in_size > 0) {
        props.lzmaProps.reduceSize = expected_in_size;
    }
    props.numTotalThreads = (num_threads > 0) ? num_threads : 2;
    props.blockSize = (num_threads > 2) ? LZMA2_ENC_PROPS_BLOCK_SIZE_AUTO : LZMA2_ENC_PROPS_BLOCK_SIZE_SOLID;
    Lzma2EncProps_Normalize(&props);

    CLzma2EncHandle enc = Lzma2Enc_Create(&g_Alloc, &g_BigAlloc);
    if (!enc) {
        return SZ_ERROR_MEM;
    }
    SRes res = Lzma2Enc_SetProps(enc, &props);
    if (res == SZ_OK) {
        *prop_out = Lzma2Enc_WriteProperties(enc);
        if (expected_in_size > 0) {
            Lzma2Enc_SetDataSize(enc, expected_in_size);
        }
        res = Lzma2Enc_Encode2(
            enc,
            &out_stream.vt,
            NULL,
            NULL,
            &in_stream.vt,
            NULL,
            0,
            NULL
        );
    }
    Lzma2Enc_Destroy(enc);

    if (out_stream.write_err) {
        return SZ_ERROR_WRITE;
    }
    return (int)res;
}
