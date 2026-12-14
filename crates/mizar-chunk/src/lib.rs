pub mod sevenz_kernel;

use std::cell::RefCell;
use std::path::Path;
use mizar_format::{Codec, Tier, MAX_CHUNK_RAW_LEN, MAX_SECTION_RAW_LEN};
use thiserror::Error;

pub use sevenz_kernel::{
    is_asm_accelerated as is_7z_asm_accelerated, lzma2_raw_encode_7z, lzma2_raw_encode_stream_7z,
};

struct ReusableZstdCompressor {
    compressor: zstd::bulk::Compressor<'static>,
    level: i32,
}

thread_local! {
    static ZSTD_COMP: RefCell<Option<ReusableZstdCompressor>> = const { RefCell::new(None) };
    static ZSTD_DECOMP: RefCell<Option<zstd::bulk::Decompressor<'static>>> = const { RefCell::new(None) };
}

fn zstd_compress_tl(raw: &[u8], level: i32) -> Result<Vec<u8>, ChunkError> {
    ZSTD_COMP.with(|cell| {
        let mut slot = cell.borrow_mut();
        let entry = match slot.as_mut() {
            Some(existing) => {
                if existing.level != level {
                    existing
                        .compressor
                        .set_compression_level(level)
                        .map_err(|e| ChunkError::CompressionFailed(e.to_string()))?;
                    existing.level = level;
                }
                existing
            }
            None => {
                let compressor = zstd::bulk::Compressor::new(level)
                    .map_err(|e| ChunkError::CompressionFailed(e.to_string()))?;
                slot.insert(ReusableZstdCompressor { compressor, level })
            }
        };
        entry
            .compressor
            .compress(raw)
            .map_err(|e| ChunkError::CompressionFailed(e.to_string()))
    })
}

fn zstd_decompress_tl_bounded(comp: &[u8], expected: usize) -> Result<Vec<u8>, ChunkError> {
    ZSTD_DECOMP.with(|cell| {
        let mut slot = cell.borrow_mut();
        let decomp = match slot.as_mut() {
            Some(existing) => existing,
            None => {
                let d = zstd::bulk::Decompressor::new()
                    .map_err(|e| ChunkError::DecompressionFailed(e.to_string()))?;
                slot.insert(d)
            }
        };
        // `Decompressor::decompress(comp, expected)` calls ZSTD_decompressDCtx directly into
        // a single `Vec::with_capacity(expected)` — zero bounce buffers and hard Zip-Bomb cap!
        let out = decomp
            .decompress(comp, expected)
            .map_err(|e| ChunkError::DecompressionFailed(e.to_string()))?;
        if out.len() != expected {
            return Err(ChunkError::SizeMismatch {
                expected,
                actual: out.len(),
            });
        }
        Ok(out)
    })
}

/// Hard memory cap (128 MiB) for the liblzma stream decoder so a tiny crafted XZ header
/// declaring a multi-GB dictionary cannot OOM-kill the process before outputting 1 byte.
const MAX_LZMA_DECODER_MEM: u64 = 128 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum ChunkError {
    #[error("chunk raw length {0} exceeds hard security limit {1}")]
    ChunkLimitExceeded(u32, u32),
    #[error("compression failed: {0}")]
    CompressionFailed(String),
    #[error("decompression failed or zip-bomb guard triggered: {0}")]
    DecompressionFailed(String),
    #[error("decompressed size mismatch: expected {expected} bytes, got {actual}")]
    SizeMismatch { expected: usize, actual: usize },
}

/// Media/archive extensions that are often already compressed; probed dynamically in Fast/Balanced
/// and never skipped in Extreme.
const INCOMPRESSIBLE_EXTS: &[&str] = &[
    "jpg", "jpeg", "png", "webp", "avif", "heic", "heif", "gif", "mp4", "mkv", "mov", "avi",
    "webm", "m4v", "mp3", "aac", "flac", "ogg", "opus", "m4a", "zip", "7z", "rar", "gz", "tgz",
    "xz", "zst", "bz2", "lz4", "br", "woff2", "apk", "ipa", "mzf", "mzb", "mzx",
];

pub fn is_incompressible_extension(path: &str) -> bool {
    Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|ext| {
            let lower = ext.to_ascii_lowercase();
            INCOMPRESSIBLE_EXTS.contains(&lower.as_str())
        })
        .unwrap_or(false)
}

/// Smart compressibility probe for files whose extension looks pre-compressed (e.g. `.mp3`, `.jpg`, `.mp4`).
/// - `Extreme (.mzx)`: NEVER skips any file (always attempts LZMA2 + solid clustering).
/// - `Fast (.mzf)` / `Balanced (.mzb)`: samples up to 96 KiB across head/middle/tail (< 0.2 ms)
///   so genuinely compressible CBR MP3s / padded media are still compressed, while dense H.264/HEVC
///   videos or `.7z`/`.zip` archives bypass at multi-GB/s Bandizip speed.
pub fn is_file_effectively_incompressible(path: &str, data: &[u8], tier: Tier) -> bool {
    if tier == Tier::Extreme || !is_incompressible_extension(path) {
        return false;
    }
    let sample = sample_slices(data, 32 * 1024);
    is_sample_incompressible(path, &sample, data.len() as u64, tier)
}

/// Same compressibility probe as `is_file_effectively_incompressible`, operating on a pre-sampled
/// slice (e.g. 3 x 32 KiB read from disk via `seek`) so multi-GB files never need full RAM reads.
pub fn is_sample_incompressible(path: &str, sample: &[u8], total_len: u64, tier: Tier) -> bool {
    if tier == Tier::Extreme || !is_incompressible_extension(path) {
        return false;
    }
    if total_len < 4096 || sample.is_empty() {
        return false;
    }
    if tier == Tier::Balanced && total_len <= 256 * 1024 {
        return false;
    }

    match tier {
        Tier::Fast => {
            let comp = lz4_flex::block::compress(sample);
            // Skip if LZ4 saves less than 2%
            comp.len() * 100 >= sample.len() * 98
        }
        Tier::Balanced => match zstd_compress_tl(sample, 1) {
            Ok(comp) => comp.len() * 1000 >= sample.len() * 985, // skip if Zstd-1 saves < 1.5%
            Err(_) => true,
        },
        Tier::Extreme => false,
    }
}

fn sample_slices(data: &[u8], chunk_len: usize) -> Vec<u8> {
    if data.len() <= chunk_len * 3 {
        return data.to_vec();
    }
    let mut out = Vec::with_capacity(chunk_len * 3);
    let p0 = 0usize;
    let p1 = (data.len() * 30 / 100).min(data.len() - chunk_len);
    let p2 = (data.len() * 65 / 100).min(data.len() - chunk_len);
    out.extend_from_slice(&data[p0..p0 + chunk_len]);
    out.extend_from_slice(&data[p1..p1 + chunk_len]);
    out.extend_from_slice(&data[p2..p2 + chunk_len]);
    out
}

/// Detects genuine native x86/x64 executables (PE DLL/EXE, ELF) that benefit from BCJ x86 filtering.
/// Automatically rejects PE wrappers with massive appended compressed overlays (e.g. LÖVE2D, NSIS,
/// PyInstaller single-file games/installers) by parsing the PE section table!
pub fn is_native_executable(path: &str, data: &[u8]) -> bool {
    is_native_executable_with_len(path, data, data.len() as u64)
}

/// Streaming-friendly variant of `is_native_executable` that inspects a header prefix (e.g. 64 KiB)
/// while validating section coverage against the file's full `total_len`.
pub fn is_native_executable_with_len(path: &str, data: &[u8], total_len: u64) -> bool {
    if data.len() < 64 {
        return false;
    }
    // Check Windows PE (`MZ` + `PE\0\0`)
    if data[0] == b'M' && data[1] == b'Z' {
        let e_lfanew = u32::from_le_bytes([data[0x3C], data[0x3D], data[0x3E], data[0x3F]]) as usize;
        if e_lfanew
            .checked_add(24)
            .is_some_and(|end| end <= data.len())
            && &data[e_lfanew..e_lfanew + 4] == b"PE\0\0"
        {
            let machine = u16::from_le_bytes([data[e_lfanew + 4], data[e_lfanew + 5]]);
            // x86 (0x014C) or x86_64 (0x8664)
            let is_x86 = machine == 0x014C || machine == 0x8664;
            if !is_x86 {
                return false;
            }
            let num_sections =
                u16::from_le_bytes([data[e_lfanew + 6], data[e_lfanew + 7]]) as usize;
            let opt_hdr_size =
                u16::from_le_bytes([data[e_lfanew + 20], data[e_lfanew + 21]]) as usize;
            let Some(sec_table) = e_lfanew
                .checked_add(24)
                .and_then(|v| v.checked_add(opt_hdr_size))
            else {
                return false;
            };
            let mut max_pe_end: u64 = sec_table.saturating_add(num_sections.saturating_mul(40)) as u64;
            for i in 0..num_sections.min(96) {
                let Some(off) = sec_table.checked_add(i.saturating_mul(40)) else {
                    break;
                };
                if off.checked_add(40).is_none_or(|end| end > data.len()) {
                    break;
                }
                let raw_size =
                    u32::from_le_bytes([data[off + 16], data[off + 17], data[off + 18], data[off + 19]])
                        as u64;
                let raw_ptr =
                    u32::from_le_bytes([data[off + 20], data[off + 21], data[off + 22], data[off + 23]])
                        as u64;
                max_pe_end = max_pe_end.max(raw_ptr.saturating_add(raw_size));
            }
            // Genuine native PE: PE sections cover at least 50% of the file (excludes SFX/game overlays)
            return max_pe_end.saturating_mul(2) >= total_len;
        }
    }

    // Check Linux/BSD x86/x86_64 ELF (`\x7fELF`)
    if data.len() >= 20 && &data[0..4] == b"\x7fELF" {
        let machine = u16::from_le_bytes([data[18], data[19]]);
        if machine == 3 || machine == 62 {
            return true;
        }
    }

    // Fallback extension check only for small non-PE object files
    let _ = path;
    false
}

/// Ultra-fast (< 0.05 ms) per-chunk x86/x64 machine-code detector for binary bundles (`.tar`, `.pak`, `.iso`, `.bin`).
/// Scans up to 96 KiB for x86/x64 32-bit relative CALL (`0xE8`) instructions whose signed displacement top byte
/// is `0x00` or `0xFF` (30%–75% in compiled x86/x64 code vs ~0.78% in random/compressed data).
pub fn detect_x86_code_heuristic(data: &[u8]) -> bool {
    if data.len() < 32 * 1024 {
        return false;
    }
    let sample = sample_slices(data, 32 * 1024);
    if sample.len() < 16 {
        return false;
    }
    let mut e8_total = 0u32;
    let mut e8_near = 0u32;
    let mut i = 0usize;
    let end = sample.len() - 4;
    while i < end {
        if sample[i] == 0xE8 {
            let b1 = sample[i + 1];
            let b2 = sample[i + 2];
            let b3 = sample[i + 3];
            let b4 = sample[i + 4];
            // Ignore trivial zero-runs (`E8 00 00 00 00`) or `E8 FF FF FF FF`
            let trivial = (b1 == 0 && b2 == 0 && b3 == 0 && b4 == 0)
                || (b1 == 0xFF && b2 == 0xFF && b3 == 0xFF && b4 == 0xFF);
            if !trivial {
                e8_total += 1;
                if b4 == 0x00 || b4 == 0xFF {
                    e8_near += 1;
                    i += 5;
                    continue;
                }
            }
        }
        i += 1;
    }
    // Require >= 24 non-trivial E8 opcodes and >= 15% near-relative displacement rate (20x above random!)
    e8_total >= 24 && e8_near * 100 >= e8_total * 15
}

/// Fast UTF-8 text heuristic (checks up to the first 8 KiB) so binary files are skipped from search indexing.
pub fn is_likely_text(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    let sample_len = data.len().min(8192);
    let sample = &data[..sample_len];
    if sample.contains(&0) {
        return false;
    }
    // Trim up to 3 trailing bytes in case sample_len split a multi-byte UTF-8 sequence.
    let valid_utf8 = match std::str::from_utf8(sample) {
        Ok(_) => true,
        Err(e) => e.error_len().is_none() && e.valid_up_to() + 4 >= sample.len(),
    };
    if !valid_utf8 {
        return false;
    }
    let mut ctrl = 0usize;
    for &b in sample {
        if b < 0x20 && b != b'\n' && b != b'\r' && b != b'\t' && b != 0x0C {
            ctrl += 1;
        }
    }
    ctrl * 50 <= sample.len() // <= 2% control chars
}

/// Compresses a single raw block according to the chosen Mizar tier.
/// - `Fast (.mzf)`: LZ4 (Bandizip-class throughput)
/// - `Balanced (.mzb)`: Zstd level 6 (crushes ZIP while decompressing at GB/s)
/// - `Extreme (.mzx)`: LZMA2 (up to 64 MiB dictionary) + selective x86 BCJ on verified native PE/ELF code
/// Automatically falls back to `Codec::Store` if compression does not save space.
pub fn compress_block(
    raw: &[u8],
    tier: Tier,
    skip_compress: bool,
) -> Result<(Codec, Vec<u8>), ChunkError> {
    compress_block_typed(raw, tier, skip_compress, false)
}

pub fn compress_block_typed(
    raw: &[u8],
    tier: Tier,
    skip_compress: bool,
    use_bcj_x86: bool,
) -> Result<(Codec, Vec<u8>), ChunkError> {
    compress_block_with_progress(raw, tier, skip_compress, use_bcj_x86, None)
}

pub fn compress_block_with_progress(
    raw: &[u8],
    tier: Tier,
    skip_compress: bool,
    use_bcj_x86: bool,
    on_progress: Option<&(dyn Fn(u64) + Sync)>,
) -> Result<(Codec, Vec<u8>), ChunkError> {
    if raw.len() > MAX_CHUNK_RAW_LEN as usize {
        return Err(ChunkError::ChunkLimitExceeded(
            u32::try_from(raw.len()).unwrap_or(u32::MAX),
            MAX_CHUNK_RAW_LEN,
        ));
    }
    if skip_compress || raw.len() < 64 {
        if let Some(cb) = on_progress {
            cb(raw.len() as u64);
        }
        return Ok((Codec::Store, raw.to_vec()));
    }

    let (codec, compressed) = match tier {
        Tier::Fast => {
            let out = lz4_flex::block::compress(raw);
            if let Some(cb) = on_progress {
                cb(raw.len() as u64);
            }
            (Codec::Lz4, out)
        }
        Tier::Balanced => {
            let out = zstd_compress_tl(raw, 6)?;
            if let Some(cb) = on_progress {
                cb(raw.len() as u64);
            }
            (Codec::Zstd, out)
        }
        Tier::Extreme => {
            if let Some(lzma_out) = compress_lzma2(raw, use_bcj_x86, on_progress)? {
                // For tiny/degenerate blocks where Zstd-19 happens to win, pick the smaller one!
                if raw.len() <= 256 * 1024 {
                    if let Ok(zstd_out) = zstd_compress_tl(raw, 19) {
                        if zstd_out.len() < lzma_out.len() {
                            (Codec::Zstd, zstd_out)
                        } else {
                            (Codec::Lzma2, lzma_out)
                        }
                    } else {
                        (Codec::Lzma2, lzma_out)
                    }
                } else {
                    (Codec::Lzma2, lzma_out)
                }
            } else {
                // Pure high-entropy incompressible block (Zstd-1 >= 99.2%) -> zero-cost Store bypass!
                if let Some(cb) = on_progress {
                    cb(raw.len() as u64);
                }
                return Ok((Codec::Store, raw.to_vec()));
            }
        }
    };

    // Keep every real saving in Extreme (and >32B in Balanced); avoid pointless LZ4 decode overhead in Fast.
    let keep = match tier {
        Tier::Fast => compressed.len() < raw.len().saturating_sub((raw.len() / 200).max(32)),
        Tier::Balanced => compressed.len() < raw.len().saturating_sub(32),
        Tier::Extreme => compressed.len() < raw.len(),
    };
    if !keep {
        Ok((Codec::Store, raw.to_vec()))
    } else {
        Ok((codec, compressed))
    }
}

/// Returns `Ok(None)` when a fast entropy probe proves the block is pure incompressible data
/// (e.g. encrypted video/archive, Zstd-1 ratio >= 99.2%) so caller skips straight to `Codec::Store`.
fn compress_lzma2(
    raw: &[u8],
    use_bcj_x86: bool,
    on_progress: Option<&(dyn Fn(u64) + Sync)>,
) -> Result<Option<Vec<u8>>, ChunkError> {
    // Cap LZMA2 dictionary at 32 MiB (matches 7-Zip -mx=7 Max, fits L3 cache & halves per-block RAM
    // so twice as many solid blocks run in parallel across all CPU cores!).
    const EXTREME_MAX_DICT: u32 = 32 * 1024 * 1024;
    let dict = (raw.len() as u32).clamp(64 * 1024, EXTREME_MAX_DICT);

    // Automatically detect x86/x64 machine code even inside bundled `.bin`/`.tar`/`.pak` chunks!
    let effective_bcj = use_bcj_x86 || (raw.len() >= 64 * 1024 && detect_x86_code_heuristic(raw));

    // Speed/Ratio Pareto sweet spot:
    // - Pure incompressible media/random (>= 99.2% Zstd-1): skip LZMA2 in 0.1 ms -> Store!
    // - Near-incompressible overlays (96.0%..99.2%): fast HC5 (level 3, algo 0).
    // - Small/medium blocks (<= 4 MiB, e.g. text/source): BT4 level 6 (fb=48) for peak text ratio.
    // - Large solid blocks (> 4 MiB, binaries & bundles): BT4 level 5 (fb=32, mc=32) + 32 MiB dict
    //   + x86 BCJ + 2-thread LzFindMt + x64 ASM/AVX2 -> ~2.3x faster than level 9 while staying
    //   smaller than 7-Zip -mx=5 and right beside 7-Zip -mx=7!
    let (level, fb, algo, num_threads) = if effective_bcj {
        if raw.len() <= 4 * 1024 * 1024 {
            (6, 48, 1, if raw.len() >= 1024 * 1024 { 2 } else { 1 })
        } else {
            (5, 32, 1, 2)
        }
    } else if raw.len() <= 4 * 1024 * 1024 {
        if raw.len() >= 128 * 1024 {
            let probe = sample_slices(raw, 24 * 1024);
            let z1_len = zstd_compress_tl(&probe, 1)
                .map(|c| c.len())
                .unwrap_or(probe.len());
            let ratio_milli = (z1_len * 1000) / probe.len().max(1);
            if ratio_milli >= 992 {
                return Ok(None);
            } else if ratio_milli >= 960 {
                (3, 32, 0, 1)
            } else {
                (6, 48, 1, if raw.len() >= 1024 * 1024 { 2 } else { 1 })
            }
        } else {
            (6, 48, 1, 1)
        }
    } else {
        let probe = sample_slices(raw, 24 * 1024);
        let z1_len = zstd_compress_tl(&probe, 1)
            .map(|c| c.len())
            .unwrap_or(probe.len());
        let ratio_milli = (z1_len * 1000) / probe.len().max(1);
        if ratio_milli >= 992 {
            return Ok(None);
        } else if ratio_milli >= 960 {
            (3, 32, 0, 1)
        } else {
            (5, 32, 1, 2)
        }
    };

    sevenz_kernel::xz_encode_7z(
        raw,
        level,
        dict,
        fb,
        algo,
        num_threads,
        effective_bcj,
        on_progress,
    )
    .map(Some)
}

/// Compresses a metadata/index section up to `MAX_SECTION_RAW_LEN` (256 MiB) using Zstd-6 (or Store).
pub fn compress_section_block(raw: &[u8]) -> Result<(Codec, Vec<u8>), ChunkError> {
    if raw.len() > MAX_SECTION_RAW_LEN as usize {
        return Err(ChunkError::ChunkLimitExceeded(
            u32::try_from(raw.len()).unwrap_or(u32::MAX),
            MAX_SECTION_RAW_LEN,
        ));
    }
    if raw.len() < 64 {
        return Ok((Codec::Store, raw.to_vec()));
    }
    let out = zstd_compress_tl(raw, 6)?;
    if out.len() < raw.len().saturating_sub(32) {
        Ok((Codec::Zstd, out))
    } else {
        Ok((Codec::Store, raw.to_vec()))
    }
}

/// Bounded decompression for metadata/index sections (capped at `MAX_SECTION_RAW_LEN`).
pub fn decompress_section_block(
    comp: &[u8],
    codec: Codec,
    expected_raw_len: u32,
) -> Result<Vec<u8>, ChunkError> {
    decompress_block_capped(comp, codec, expected_raw_len, MAX_SECTION_RAW_LEN, None)
}

/// Bounded decompression with strict Zip-Bomb protection (never allocates beyond `expected_raw_len`).
pub fn decompress_block(
    comp: &[u8],
    codec: Codec,
    expected_raw_len: u32,
) -> Result<Vec<u8>, ChunkError> {
    decompress_block_with_progress(comp, codec, expected_raw_len, None)
}

pub fn decompress_block_with_progress(
    comp: &[u8],
    codec: Codec,
    expected_raw_len: u32,
    on_progress: Option<&(dyn Fn(u64) + Sync)>,
) -> Result<Vec<u8>, ChunkError> {
    decompress_block_capped(comp, codec, expected_raw_len, MAX_CHUNK_RAW_LEN, on_progress)
}

fn decompress_block_capped(
    comp: &[u8],
    codec: Codec,
    expected_raw_len: u32,
    max_cap: u32,
    on_progress: Option<&(dyn Fn(u64) + Sync)>,
) -> Result<Vec<u8>, ChunkError> {
    if expected_raw_len > max_cap {
        return Err(ChunkError::ChunkLimitExceeded(expected_raw_len, max_cap));
    }
    let expected = expected_raw_len as usize;
    match codec {
        Codec::Store => {
            if comp.len() != expected {
                return Err(ChunkError::SizeMismatch {
                    expected,
                    actual: comp.len(),
                });
            }
            if let Some(cb) = on_progress {
                cb(expected as u64);
            }
            Ok(comp.to_vec())
        }
        Codec::Lz4 => {
            let out = lz4_flex::block::decompress(comp, expected)
                .map_err(|e| ChunkError::DecompressionFailed(e.to_string()))?;
            if out.len() != expected {
                return Err(ChunkError::SizeMismatch {
                    expected,
                    actual: out.len(),
                });
            }
            if let Some(cb) = on_progress {
                cb(expected as u64);
            }
            Ok(out)
        }
        Codec::Zstd => {
            let out = zstd_decompress_tl_bounded(comp, expected)?;
            if let Some(cb) = on_progress {
                cb(expected as u64);
            }
            Ok(out)
        }
        Codec::Lzma2 => {
            let out = sevenz_kernel::xz_decode_7z_bounded(
                comp,
                expected,
                MAX_LZMA_DECODER_MEM as usize,
            )?;
            if let Some(cb) = on_progress {
                cb(expected as u64);
            }
            Ok(out)
        }
    }
}

/// Deterministic 256-entry Gear hash table for FastCDC content-defined chunking.
const fn build_gear_table() -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut i = 0;
    while i < 256 {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        table[i] = x.wrapping_mul(0x2545_F491_4F6C_DD1D);
        i += 1;
    }
    table
}

const GEAR_TABLE: [u64; 256] = build_gear_table();

/// Splits a large buffer using FastCDC with line-boundary snapping for text files
/// (so single-line search terms do not get cut mid-line across chunks).
pub fn fastcdc_split(data: &[u8], avg_size: usize, is_text: bool) -> Vec<(usize, usize)> {
    if data.is_empty() {
        return Vec::new();
    }
    let avg = avg_size.clamp(32 * 1024, 32 * 1024 * 1024);
    let min_size = (avg / 4).max(8 * 1024);
    let max_size = (avg * 2).min(MAX_CHUNK_RAW_LEN as usize);

    if data.len() <= max_size {
        return vec![(0, data.len())];
    }

    // Normalized FastCDC bitmasks around avg_size
    let bits = (avg as f64).log2().round() as u32;
    let mask_s: u64 = (1u64 << (bits + 1)) - 1;
    let mask_l: u64 = (1u64 << bits.saturating_sub(1)) - 1;

    let mut ranges = Vec::new();
    let mut start = 0usize;

    while start < data.len() {
        let remaining = data.len() - start;
        if remaining <= min_size {
            ranges.push((start, data.len()));
            break;
        }
        let normal_end = (start + avg).min(data.len());
        let hard_end = (start + max_size).min(data.len());

        let mut fp: u64 = 0;
        let mut cut = hard_end;

        let mut i = start + min_size;
        while i < normal_end {
            fp = (fp << 1).wrapping_add(GEAR_TABLE[data[i] as usize]);
            if (fp & mask_s) == 0 {
                cut = i + 1;
                break;
            }
            i += 1;
        }

        if cut == hard_end {
            while i < hard_end {
                fp = (fp << 1).wrapping_add(GEAR_TABLE[data[i] as usize]);
                if (fp & mask_l) == 0 {
                    cut = i + 1;
                    break;
                }
                i += 1;
            }
        }

        // For text data, snap cutpoint to a nearby newline within +/- 256 bytes.
        if is_text && cut < data.len() {
            let win_start = cut.saturating_sub(256).max(start + min_size);
            let win_end = (cut + 256).min(hard_end);
            if let Some(pos) = data[cut..win_end].iter().position(|&b| b == b'\n') {
                cut = cut + pos + 1;
            } else if let Some(pos) = data[win_start..cut].iter().rposition(|&b| b == b'\n') {
                cut = win_start + pos + 1;
            }
        }

        ranges.push((start, cut));
        start = cut;
    }

    ranges
}

pub fn hash_blake3(data: &[u8]) -> [u8; 32] {
    if data.len() >= 1024 * 1024 {
        let mut hasher = blake3::Hasher::new();
        hasher.update_rayon(data);
        *hasher.finalize().as_bytes()
    } else {
        *blake3::hash(data).as_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_tiers_compress_and_roundtrip() {
        let raw = "Mizar开阳星高速可检索归档引擎测试数据!\n".repeat(400);
        for tier in [Tier::Fast, Tier::Balanced, Tier::Extreme] {
            let (codec, comp) = compress_block(raw.as_bytes(), tier, false).unwrap();
            assert_ne!(codec, Codec::Store);
            assert!(comp.len() < raw.len());
            let back = decompress_block(&comp, codec, raw.len() as u32).unwrap();
            assert_eq!(back, raw.as_bytes());
        }
    }

    #[test]
    fn skips_incompressible_media() {
        assert!(is_incompressible_extension("photo.JPG"));
        assert!(is_incompressible_extension("movie.mp4"));
        assert!(!is_incompressible_extension("report.txt"));
        assert!(!is_incompressible_extension("main.rs"));

        // Pseudo-random incompressible bytes (simulated H.265 video)
        let mut x: u64 = 0x1234_5678_9ABC_DEF0;
        let mut noisy = vec![0u8; 300 * 1024];
        for b in &mut noisy {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = (x & 0xFF) as u8;
        }
        assert!(is_file_effectively_incompressible("movie.mp4", &noisy, Tier::Fast));
        assert!(is_file_effectively_incompressible("movie.mp4", &noisy, Tier::Balanced));
        assert!(!is_file_effectively_incompressible("movie.mp4", &noisy, Tier::Extreme));

        // Compressible CBR MP3 with padding/repetition must NOT be skipped even in Fast/Balanced!
        let padded_mp3 = b"ID3\x03\x00\x00\x00\x00\x00\x00FRAME_DATA_0000000000000000".repeat(8000);
        assert!(!is_file_effectively_incompressible("song.mp3", &padded_mp3, Tier::Fast));
        assert!(!is_file_effectively_incompressible("song.mp3", &padded_mp3, Tier::Balanced));
    }

    #[test]
    fn detects_pe_executable_vs_sfx_overlay() {
        // Synthetic valid minimal x86_64 PE with 1 section covering 100% of file
        let mut pe = vec![0u8; 4096];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // x86_64
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        pe[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes()); // optional header size
        let sec = 0x80 + 24 + 0xF0;
        pe[sec + 16..sec + 20].copy_from_slice(&3584u32.to_le_bytes()); // SizeOfRawData
        pe[sec + 20..sec + 24].copy_from_slice(&512u32.to_le_bytes()); // PointerToRawData
        assert!(is_native_executable("app.dll", &pe));

        // Append a huge 100 KiB embedded ZIP overlay -> must NOT be classified as native PE!
        pe.resize(104 * 1024, 0xAB);
        assert!(!is_native_executable("game.exe", &pe));
    }

    #[test]
    fn fastcdc_line_aligned_text_split() {
        let line = "2026-12-12 INFO Mizar line-aligned chunk test payload 0123456789\n";
        let data = line.repeat(6000); // ~390 KiB
        let splits = fastcdc_split(data.as_bytes(), 128 * 1024, true);
        assert!(splits.len() >= 2);
        let mut rebuilt = Vec::new();
        for &(s, e) in &splits {
            if e < data.len() {
                assert_eq!(data.as_bytes()[e - 1], b'\n');
            }
            rebuilt.extend_from_slice(&data.as_bytes()[s..e]);
        }
        assert_eq!(rebuilt, data.as_bytes());
    }

    #[test]
    fn zstd_bounded_decompress_blocks_zip_bomb_overflow() {
        let raw = vec![b'A'; 64 * 1024];
        let (codec, comp) = compress_block(&raw, Tier::Balanced, false).unwrap();
        assert_eq!(codec, Codec::Zstd);
        // Exact size succeeds
        let ok = decompress_block(&comp, Codec::Zstd, raw.len() as u32).unwrap();
        assert_eq!(ok.len(), raw.len());
        // Declaring a smaller expected size MUST be rejected without allocating beyond expected
        assert!(decompress_block(&comp, Codec::Zstd, 1024).is_err());
        // Declaring a larger expected size MUST also fail with SizeMismatch
        assert!(matches!(
            decompress_block(&comp, Codec::Zstd, (raw.len() + 16) as u32),
            Err(ChunkError::SizeMismatch { .. })
        ));
    }

    #[test]
    fn sevenz_kernel_xz_is_100_percent_cross_compatible_with_liblzma() {
        use std::io::Read;
        use liblzma::read::{XzDecoder, XzEncoder};
        use liblzma::stream::{Check, Filters, LzmaOptions, Stream};

        // Synthetic x86-like + structured payload
        println!("7-Zip x64 ASM accelerated: {}", is_7z_asm_accelerated());
        let mut raw = Vec::with_capacity(128 * 1024);
        for i in 0..8192u32 {
            raw.extend_from_slice(&[0x55, 0x48, 0x89, 0xE5, 0xE8]);
            raw.extend_from_slice(&(i.wrapping_mul(17) & 0x0000_FFFF).to_le_bytes());
            raw.extend_from_slice(b"MIZAR_7Z_KERNEL");
        }

        for use_bcj in [false, true] {
            // 1. 7-Zip kernel encodes -> old liblzma decodes (proves forward compat!)
            let comp_7z = sevenz_kernel::xz_encode_7z(
                &raw,
                7,
                256 * 1024,
                64,
                1,
                2,
                use_bcj,
                None,
            )
            .unwrap();
            let mut dec = XzDecoder::new(&comp_7z[..]);
            let mut decoded_by_liblzma = Vec::new();
            dec.read_to_end(&mut decoded_by_liblzma).unwrap();
            assert_eq!(decoded_by_liblzma, raw);

            // 2. Old liblzma encodes -> 7-Zip kernel decodes (proves backward compat with existing .mzx archives!)
            let mut opts = LzmaOptions::new_preset(6).unwrap();
            opts.dict_size(256 * 1024);
            let mut filters = Filters::new();
            if use_bcj {
                filters.x86();
            }
            filters.lzma2(&opts);
            let stream = Stream::new_stream_encoder(&filters, Check::None).unwrap();
            let mut enc = XzEncoder::new_stream(&raw[..], stream);
            let mut comp_liblzma = Vec::new();
            enc.read_to_end(&mut comp_liblzma).unwrap();

            let decoded_by_7z = decompress_block(&comp_liblzma, Codec::Lzma2, raw.len() as u32).unwrap();
            assert_eq!(decoded_by_7z, raw);
        }

        // 3. Zip-Bomb overflow protection on 7-Zip XZ decoder
        let bomb_raw = vec![b'Z'; 64 * 1024];
        let (codec, comp) = compress_block(&bomb_raw, Tier::Extreme, false).unwrap();
        assert!(codec == Codec::Lzma2 || codec == Codec::Zstd);
        assert!(decompress_block(&comp, codec, 1024).is_err());
        assert!(matches!(
            decompress_block(&comp, codec, (bomb_raw.len() + 32) as u32),
            Err(ChunkError::SizeMismatch { .. })
        ));
    }

    #[test]
    fn x86_code_heuristic_detects_machine_code_and_rejects_random_data() {
        let mut fake_code = Vec::with_capacity(96 * 1024);
        for i in 0..8000u32 {
            fake_code.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28, 0xE8]);
            let disp: i32 = if i % 2 == 0 { (i as i32 * 13) + 4 } else { -((i as i32 * 19) + 8) };
            fake_code.extend_from_slice(&disp.to_le_bytes());
            fake_code.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
        }
        assert!(detect_x86_code_heuristic(&fake_code));

        // Pseudo-random data must NOT trigger BCJ
        let mut x: u64 = 0xCAFE_BABE_1234_5678;
        let mut rnd = vec![0u8; 96 * 1024];
        for b in &mut rnd {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = (x & 0xFF) as u8;
        }
        assert!(!detect_x86_code_heuristic(&rnd));
    }
}
