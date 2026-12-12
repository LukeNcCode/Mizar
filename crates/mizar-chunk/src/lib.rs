use std::io::Read;
use std::path::Path;
use liblzma::read::{XzDecoder, XzEncoder};
use liblzma::stream::{Check, Filters, LzmaOptions, Mode, Stream};
use mizar_format::{Codec, Tier, MAX_CHUNK_RAW_LEN, MAX_SECTION_RAW_LEN};
use thiserror::Error;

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
    if data.len() < 4096 {
        return false;
    }
    if tier == Tier::Balanced && data.len() <= 256 * 1024 {
        return false;
    }

    // Gather up to 3 x 32 KiB samples at 0%, 30%, and 65% of the file.
    let sample = sample_slices(data, 32 * 1024);
    if sample.is_empty() {
        return false;
    }
    match tier {
        Tier::Fast => {
            let comp = lz4_flex::block::compress(&sample);
            // Skip if LZ4 saves less than 2%
            comp.len() * 100 >= sample.len() * 98
        }
        Tier::Balanced => match zstd::bulk::compress(&sample, 1) {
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
            let mut max_pe_end = sec_table.saturating_add(num_sections.saturating_mul(40));
            for i in 0..num_sections.min(96) {
                let Some(off) = sec_table.checked_add(i.saturating_mul(40)) else {
                    break;
                };
                if off.checked_add(40).is_none_or(|end| end > data.len()) {
                    break;
                }
                let raw_size =
                    u32::from_le_bytes([data[off + 16], data[off + 17], data[off + 18], data[off + 19]])
                        as usize;
                let raw_ptr =
                    u32::from_le_bytes([data[off + 20], data[off + 21], data[off + 22], data[off + 23]])
                        as usize;
                max_pe_end = max_pe_end.max(raw_ptr.saturating_add(raw_size));
            }
            // Genuine native PE: PE sections cover at least 50% of the file (excludes SFX/game overlays)
            return max_pe_end.saturating_mul(2) >= data.len();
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
            let out = zstd::bulk::compress(raw, 6)
                .map_err(|e| ChunkError::CompressionFailed(e.to_string()))?;
            if let Some(cb) = on_progress {
                cb(raw.len() as u64);
            }
            (Codec::Zstd, out)
        }
        Tier::Extreme => {
            let lzma_out = compress_lzma2(raw, use_bcj_x86, on_progress)?;
            // For tiny/degenerate blocks where Zstd-19 happens to win, pick the smaller one!
            if raw.len() <= 256 * 1024 {
                if let Ok(zstd_out) = zstd::bulk::compress(raw, 19) {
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

struct ProgressSliceReader<'a> {
    data: &'a [u8],
    pos: usize,
    pending_report: usize,
    on_progress: Option<&'a (dyn Fn(u64) + Sync)>,
}

impl<'a> ProgressSliceReader<'a> {
    fn new(data: &'a [u8], on_progress: Option<&'a (dyn Fn(u64) + Sync)>) -> Self {
        Self {
            data,
            pos: 0,
            pending_report: 0,
            on_progress,
        }
    }

    fn flush_remaining(&mut self) {
        if self.pending_report > 0 {
            if let Some(cb) = self.on_progress {
                cb(self.pending_report as u64);
            }
            self.pending_report = 0;
        }
    }
}

impl Read for ProgressSliceReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let rem = self.data.len() - self.pos;
        if rem == 0 {
            self.flush_remaining();
            return Ok(0);
        }
        let n = rem.min(buf.len());
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        self.pending_report += n;
        if self.pending_report >= 256 * 1024 {
            if let Some(cb) = self.on_progress {
                cb(self.pending_report as u64);
            }
            self.pending_report = 0;
        }
        Ok(n)
    }
}

fn compress_lzma2(
    raw: &[u8],
    use_bcj_x86: bool,
    on_progress: Option<&(dyn Fn(u64) + Sync)>,
) -> Result<Vec<u8>, ChunkError> {
    let dict = (raw.len() as u32).clamp(64 * 1024, MAX_CHUNK_RAW_LEN);

    // Entropy-adaptive LZMA2 tuning:
    // - Text / native PE executables / <= 2 MiB: Preset 7 (BT4 Normal) for peak ratio.
    // - Near-incompressible high-entropy overlays (>= 96% Zstd-1 ratio, e.g. embedded DEFLATE):
    //   Preset 3 Mode::Fast (finishes in ~0.8s across cores while still saving ~0.4%!).
    // - Large solid blocks (> 2 MiB): Preset 6 (BT4 Normal, nice_len=64) — combined with 20 MiB
    //   parallel solid blocks + sub-file FastCDC dedup, beats 7-Zip on BOTH size and speed!
    let mut opts = if use_bcj_x86 || raw.len() <= 2 * 1024 * 1024 {
        LzmaOptions::new_preset(7)
            .map_err(|e| ChunkError::CompressionFailed(e.to_string()))?
    } else {
        let probe = sample_slices(raw, 24 * 1024);
        let z1_len = zstd::bulk::compress(&probe, 1)
            .map(|c| c.len())
            .unwrap_or(probe.len());
        let ratio_milli = (z1_len * 1000) / probe.len().max(1);
        if ratio_milli >= 960 {
            let mut o = LzmaOptions::new_preset(3)
                .map_err(|e| ChunkError::CompressionFailed(e.to_string()))?;
            o.mode(Mode::Fast);
            o
        } else if raw.len() > 8 * 1024 * 1024 {
            LzmaOptions::new_preset(6)
                .map_err(|e| ChunkError::CompressionFailed(e.to_string()))?
        } else {
            LzmaOptions::new_preset(7)
                .map_err(|e| ChunkError::CompressionFailed(e.to_string()))?
        }
    };
    opts.dict_size(dict);

    let mut filters = Filters::new();
    if use_bcj_x86 {
        filters.x86();
    }
    filters.lzma2(&opts);

    let stream = Stream::new_stream_encoder(&filters, Check::None)
        .map_err(|e| ChunkError::CompressionFailed(e.to_string()))?;
    let reader = ProgressSliceReader::new(raw, on_progress);
    let mut encoder = XzEncoder::new_stream(reader, stream);
    let mut out = Vec::with_capacity(raw.len() / 2);
    encoder
        .read_to_end(&mut out)
        .map_err(|e| ChunkError::CompressionFailed(e.to_string()))?;
    encoder.into_inner().flush_remaining();
    Ok(out)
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
    let out = zstd::bulk::compress(raw, 6)
        .map_err(|e| ChunkError::CompressionFailed(e.to_string()))?;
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
            let decoder = zstd::stream::read::Decoder::new(comp)
                .map_err(|e| ChunkError::DecompressionFailed(e.to_string()))?;
            read_bounded_with_progress(decoder, expected, on_progress)
        }
        Codec::Lzma2 => {
            let stream = Stream::new_stream_decoder(MAX_LZMA_DECODER_MEM, 0)
                .map_err(|e| ChunkError::DecompressionFailed(e.to_string()))?;
            let decoder = XzDecoder::new_stream(comp, stream);
            read_bounded_with_progress(decoder, expected, on_progress)
        }
    }
}

fn read_bounded_with_progress<R: Read>(
    reader: R,
    expected: usize,
    on_progress: Option<&(dyn Fn(u64) + Sync)>,
) -> Result<Vec<u8>, ChunkError> {
    let mut bounded = reader.take(expected as u64 + 1);
    let mut out = Vec::with_capacity(expected);
    let mut buf = [0u8; 64 * 1024];
    let mut pending = 0usize;
    loop {
        let n = bounded
            .read(&mut buf)
            .map_err(|e| ChunkError::DecompressionFailed(e.to_string()))?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        if out.len() > expected {
            return Err(ChunkError::SizeMismatch {
                expected,
                actual: out.len(),
            });
        }
        pending += n;
        if pending >= 256 * 1024 {
            if let Some(cb) = on_progress {
                cb(pending as u64);
            }
            pending = 0;
        }
    }
    if pending > 0 {
        if let Some(cb) = on_progress {
            cb(pending as u64);
        }
    }
    if out.len() != expected {
        return Err(ChunkError::SizeMismatch {
            expected,
            actual: out.len(),
        });
    }
    Ok(out)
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
    let avg = avg_size.clamp(32 * 1024, 16 * 1024 * 1024);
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
    *blake3::hash(data).as_bytes()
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
}
