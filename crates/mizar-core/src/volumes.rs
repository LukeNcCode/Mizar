use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::{ArchiveReader, MizarError, ProgressCallback, ProgressEvent};

/// Minimum allowed split volume size (64 KiB) to prevent accidental millions of tiny parts.
pub const MIN_SPLIT_VOLUME_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone)]
pub struct SplitStats {
    pub source_path: PathBuf,
    pub part_paths: Vec<PathBuf>,
    pub total_bytes: u64,
    pub part_size: u64,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone)]
pub struct MergeStats {
    pub first_part: PathBuf,
    pub output_path: PathBuf,
    pub parts_merged: usize,
    pub total_bytes: u64,
    pub elapsed_ms: u128,
}

/// Parses human-friendly volume size strings such as `"200M"`, `"50MiB"`, `"1.9G"`, `"1048576"`.
pub fn parse_volume_size(spec: &str) -> Result<u64, MizarError> {
    let s = spec.trim();
    if s.is_empty() {
        return Err(MizarError::InvalidInput("分卷大小不能为空".into()));
    }
    let lower = s.to_ascii_lowercase();
    let (num_part, mult): (&str, f64) = if let Some(v) = lower.strip_suffix("gib") {
        (v, 1024.0 * 1024.0 * 1024.0)
    } else if let Some(v) = lower.strip_suffix("gb") {
        (v, 1024.0 * 1024.0 * 1024.0)
    } else if let Some(v) = lower.strip_suffix('g') {
        (v, 1024.0 * 1024.0 * 1024.0)
    } else if let Some(v) = lower.strip_suffix("mib") {
        (v, 1024.0 * 1024.0)
    } else if let Some(v) = lower.strip_suffix("mb") {
        (v, 1024.0 * 1024.0)
    } else if let Some(v) = lower.strip_suffix('m') {
        (v, 1024.0 * 1024.0)
    } else if let Some(v) = lower.strip_suffix("kib") {
        (v, 1024.0)
    } else if let Some(v) = lower.strip_suffix("kb") {
        (v, 1024.0)
    } else if let Some(v) = lower.strip_suffix('k') {
        (v, 1024.0)
    } else if let Some(v) = lower.strip_suffix('b') {
        (v, 1.0)
    } else {
        (lower.as_str(), 1.0)
    };

    let val: f64 = num_part
        .trim()
        .parse()
        .map_err(|_| MizarError::InvalidInput(format!("无法解析分卷大小：'{spec}'（示例：50M、190M、1.9G）")))?;
    if !val.is_finite() || val <= 0.0 {
        return Err(MizarError::InvalidInput(format!("分卷大小必须大于 0：'{spec}'")));
    }
    let bytes = (val * mult).round() as u64;
    if bytes < MIN_SPLIT_VOLUME_BYTES {
        return Err(MizarError::InvalidInput(format!(
            "单卷大小不能小于 64 KiB（当前为 {bytes} B）"
        )));
    }
    Ok(bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VolumeNaming {
    /// Modern Mizar native naming: `<stem>.part001.<ext>` (e.g. `Lenovo.part001.mzx`).
    /// Keeps `.mzf / .mzb / .mzx` as the final extension so every single volume inherits
    /// Mizar's tier icon, double-click association, and Windows Explorer context menu.
    PartBeforeExt,
    /// Legacy 7z-style trailing numeric naming: `<stem>.<ext>.001` (kept for backward-compatible read/merge).
    TrailingDigits,
}

fn is_mizar_ext(ext: &str) -> bool {
    matches!(ext.to_ascii_lowercase().as_str(), "mzf" | "mzb" | "mzx")
}

fn parse_split_volume_spec(path: &Path) -> Option<(PathBuf, usize, u32, VolumeNaming)> {
    let fname = path.file_name()?.to_str()?;
    let parent = path.parent().unwrap_or_else(|| Path::new(""));
    let make_path = |name: String| {
        if parent.as_os_str().is_empty() {
            PathBuf::from(name)
        } else {
            parent.join(name)
        }
    };

    // 1. Modern native naming: `<stem>.part001.<mzf|mzb|mzx>`
    if let Some((before_ext, ext)) = fname.rsplit_once('.') {
        if is_mizar_ext(ext) {
            if let Some((stem, part_seg)) = before_ext.rsplit_once('.') {
                if !stem.is_empty() && part_seg.len() >= 5 {
                    let prefix = &part_seg[..4];
                    let digits = &part_seg[4..];
                    if prefix.eq_ignore_ascii_case("part")
                        && !digits.is_empty()
                        && digits.bytes().all(|b| b.is_ascii_digit())
                    {
                        if let Ok(idx) = digits.parse::<u32>() {
                            if idx > 0 {
                                let base_name = format!("{stem}.{ext}");
                                return Some((
                                    make_path(base_name),
                                    digits.len(),
                                    idx,
                                    VolumeNaming::PartBeforeExt,
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Classic trailing-digit naming: `<stem>.<mzf|mzb|mzx>.001`
    let (base_name, ext) = fname.rsplit_once('.')?;
    if ext.len() < 3 || !ext.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let lower_base = base_name.to_ascii_lowercase();
    if !(lower_base.ends_with(".mzf")
        || lower_base.ends_with(".mzb")
        || lower_base.ends_with(".mzx"))
    {
        return None;
    }
    let idx: u32 = ext.parse().ok()?;
    if idx == 0 {
        return None;
    }
    Some((
        make_path(base_name.to_string()),
        ext.len(),
        idx,
        VolumeNaming::TrailingDigits,
    ))
}

/// If `path` looks like a Mizar split volume (`*.part001.mzb` or legacy `*.mzb.001`),
/// returns `(base_archive_path, digit_width, part_index_1_based)`.
pub fn parse_split_volume_path(path: &Path) -> Option<(PathBuf, usize, u32)> {
    let (base, width, idx, _) = parse_split_volume_spec(path)?;
    Some((base, width, idx))
}

/// Returns `true` if `path` is a Mizar split volume file (e.g. `archive.part001.mzb` or `archive.mzb.001`).
pub fn is_split_volume_path(path: &Path) -> bool {
    parse_split_volume_spec(path).is_some()
}

/// Returns `true` specifically for the first volume (`*.part001.mzb` or `*.mzb.001`).
pub fn is_first_split_volume_path(path: &Path) -> bool {
    parse_split_volume_spec(path)
        .map(|(_, _, idx, _)| idx == 1)
        .unwrap_or(false)
}

fn format_part_path(base: &Path, idx: u32, width: usize, naming: VolumeNaming) -> PathBuf {
    if naming == VolumeNaming::PartBeforeExt {
        if let Some(fname) = base.file_name().and_then(|n| n.to_str()) {
            if let Some((stem, ext)) = fname.rsplit_once('.') {
                if !stem.is_empty() && is_mizar_ext(ext) {
                    let part_name = format!("{stem}.part{idx:0width$}.{ext}");
                    let parent = base.parent().unwrap_or_else(|| Path::new(""));
                    return if parent.as_os_str().is_empty() {
                        PathBuf::from(part_name)
                    } else {
                        parent.join(part_name)
                    };
                }
            }
        }
    }
    let mut os = base.as_os_str().to_os_string();
    os.push(format!(".{idx:0width$}"));
    PathBuf::from(os)
}

/// Discovers all contiguous volume files (`*.part001.mzb ..` or `*.mzb.001 ..`) given any part path.
pub fn discover_volume_parts(any_part: &Path) -> Result<(PathBuf, Vec<PathBuf>), MizarError> {
    let (base, width, clicked_idx, naming) = parse_split_volume_spec(any_part).ok_or_else(|| {
        MizarError::InvalidInput(format!(
            "不是有效的 Mizar 分卷文件（如 *.part001.mzb 或 *.mzb.001）：{}",
            any_part.display()
        ))
    })?;

    let first = format_part_path(&base, 1, width, naming);
    if !first.exists() {
        return Err(MizarError::InvalidInput(format!(
            "缺少首个分卷文件：{}",
            first.display()
        )));
    }

    let mut parts = Vec::new();
    let mut idx = 1u32;
    loop {
        let p = format_part_path(&base, idx, width, naming);
        if p.exists() {
            parts.push(p);
            idx = idx
                .checked_add(1)
                .ok_or_else(|| MizarError::InvalidInput("分卷数量超出上限".into()))?;
            if parts.len() > 9999 {
                return Err(MizarError::InvalidInput("分卷数量超过 9999 个安全上限".into()));
            }
        } else {
            break;
        }
    }

    if clicked_idx as usize > parts.len() {
        let missing = format_part_path(&base, (parts.len() + 1) as u32, width, naming);
        return Err(MizarError::InvalidInput(format!(
            "分卷不连续，缺少中间分卷：{}",
            missing.display()
        )));
    }

    // Also check if a higher-numbered gap part exists (e.g. part001, part003 with missing part002)
    let gap_probe = format_part_path(&base, (parts.len() + 2) as u32, width, naming);
    if gap_probe.exists() {
        let missing = format_part_path(&base, (parts.len() + 1) as u32, width, naming);
        return Err(MizarError::InvalidInput(format!(
            "检测到缺失的中间分卷：{}（请补齐所有分卷后再打开或合卷）",
            missing.display()
        )));
    }

    Ok((base, parts))
}

struct VolumePart {
    file: File,
    start_offset: u64,
    len: u64,
}

/// Zero-merge virtual random-access `ArchiveReader` over split `.mzf/.mzb/.mzx` volumes (`.001`..`.NNN`).
/// Enables instant browse, full-text search, single-file preview/extraction, and virtual drive mount
/// directly from split volumes without merging them on disk!
pub struct SplitVolumeArchiveReader {
    parts: Vec<VolumePart>,
    total_len: u64,
}

impl SplitVolumeArchiveReader {
    pub fn open(any_part: &Path) -> Result<Self, MizarError> {
        let (_, part_paths) = discover_volume_parts(any_part)?;
        let mut parts = Vec::with_capacity(part_paths.len());
        let mut cursor = 0u64;
        for p in part_paths {
            let file = File::open(&p)?;
            let len = file.metadata()?.len();
            if len == 0 {
                return Err(MizarError::InvalidInput(format!(
                    "分卷文件为空或已损坏：{}",
                    p.display()
                )));
            }
            parts.push(VolumePart {
                file,
                start_offset: cursor,
                len,
            });
            cursor = cursor
                .checked_add(len)
                .ok_or_else(|| MizarError::InvalidInput("分卷总大小溢出".into()))?;
        }
        Ok(Self {
            parts,
            total_len: cursor,
        })
    }

    pub fn part_count(&self) -> usize {
        self.parts.len()
    }
}

impl ArchiveReader for SplitVolumeArchiveReader {
    fn len(&self) -> u64 {
        self.total_len
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let end = offset.checked_add(buf.len() as u64).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "split volume offset overflow")
        })?;
        if end > self.total_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "read beyond end of split archive volumes",
            ));
        }

        // Binary search for starting part
        let mut part_idx = match self
            .parts
            .binary_search_by_key(&offset, |p| p.start_offset)
        {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };

        let mut remaining = buf;
        let mut cur_off = offset;
        while !remaining.is_empty() {
            let part = self.parts.get(part_idx).ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "missing split volume part")
            })?;
            let local_off = cur_off - part.start_offset;
            let avail = (part.len - local_off) as usize;
            let take = avail.min(remaining.len());
            read_file_exact_at(&part.file, local_off, &mut remaining[..take])?;
            remaining = &mut remaining[take..];
            cur_off += take as u64;
            part_idx += 1;
        }
        Ok(())
    }

    fn volume_count(&self) -> usize {
        self.parts.len()
    }
}

fn read_file_exact_at(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut filled = 0usize;
        while filled < buf.len() {
            let n = file.seek_read(&mut buf[filled..], offset + filled as u64)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF reading volume part",
                ));
            }
            filled += n;
        }
        Ok(())
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_exact_at(buf, offset)
    }
    #[cfg(not(any(windows, unix)))]
    {
        use std::io::{Read, Seek, SeekFrom};
        let mut cloned = file.try_clone()?;
        cloned.seek(SeekFrom::Start(offset))?;
        cloned.read_exact(buf)
    }
}

/// Splits an existing `.mzf / .mzb / .mzx` archive into numbered volumes (`archive.mzb.001`, `.002`, ...).
/// If `remove_source` is true, deletes the original unsplit file only after all volumes are flushed safely.
pub fn split_archive_volumes_with_progress(
    source: &Path,
    part_size: u64,
    remove_source: bool,
    progress: Option<ProgressCallback<'_>>,
) -> Result<SplitStats, MizarError> {
    if part_size < MIN_SPLIT_VOLUME_BYTES {
        return Err(MizarError::InvalidInput(
            "单卷大小不能小于 64 KiB".into(),
        ));
    }
    if !source.is_file() {
        return Err(MizarError::InvalidInput(format!(
            "待分卷压缩包不存在：{}",
            source.display()
        )));
    }
    let start = Instant::now();
    let total_bytes = fs::metadata(source)?.len();
    if total_bytes == 0 {
        return Err(MizarError::InvalidInput("压缩包文件为空，无法分卷".into()));
    }
    let num_parts = total_bytes.div_ceil(part_size);
    if num_parts > 9999 {
        return Err(MizarError::InvalidInput(format!(
            "按当前单卷大小将产生 {num_parts} 个分卷（超过 9999 安全上限），请调大单卷体积"
        )));
    }
    let width = if num_parts >= 1000 { 4 } else { 3 };
    let naming = if source
        .extension()
        .and_then(|e| e.to_str())
        .map(is_mizar_ext)
        .unwrap_or(false)
    {
        VolumeNaming::PartBeforeExt
    } else {
        VolumeNaming::TrailingDigits
    };

    let mut src_file = File::open(source)?;
    let mut part_paths = Vec::with_capacity(num_parts as usize);
    let mut done_bytes = 0u64;
    let mut buf = vec![0u8; 1024 * 1024];

    for part_idx in 1..=(num_parts as u32) {
        let part_path = format_part_path(source, part_idx, width, naming);
        let mut out = File::create(&part_path)?;
        let mut remaining_in_part = part_size.min(total_bytes - done_bytes);
        while remaining_in_part > 0 {
            let to_read = (remaining_in_part as usize).min(buf.len());
            let n = src_file.read(&mut buf[..to_read])?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n])?;
            remaining_in_part -= n as u64;
            done_bytes += n as u64;
            if let Some(cb) = progress {
                cb(ProgressEvent {
                    phase: "智能切分分卷".to_string(),
                    fraction: (done_bytes as f32 / total_bytes as f32).min(0.99),
                    done_bytes,
                    total_bytes,
                    detail: format!("正在写入分卷 {part_idx} / {num_parts}"),
                });
            }
        }
        out.flush()?;
        part_paths.push(part_path);
    }

    drop(src_file);
    if remove_source {
        let _ = fs::remove_file(source);
    }

    if let Some(cb) = progress {
        cb(ProgressEvent {
            phase: "智能切分分卷".to_string(),
            fraction: 1.0,
            done_bytes: total_bytes,
            total_bytes,
            detail: format!("已生成 {num_parts} 个分卷"),
        });
    }

    Ok(SplitStats {
        source_path: source.to_path_buf(),
        part_paths,
        total_bytes,
        part_size,
        elapsed_ms: start.elapsed().as_millis(),
    })
}

/// Merges a sequence of split volumes (`archive.mzb.001`, `.002`, ...) back into a single unified archive.
pub fn merge_archive_volumes_with_progress(
    any_part: &Path,
    output_override: Option<&Path>,
    progress: Option<ProgressCallback<'_>>,
) -> Result<MergeStats, MizarError> {
    let start = Instant::now();
    let (default_base, parts) = discover_volume_parts(any_part)?;
    let out_path = output_override
        .map(Path::to_path_buf)
        .unwrap_or(default_base);

    let mut total_bytes = 0u64;
    for p in &parts {
        total_bytes = total_bytes
            .checked_add(fs::metadata(p)?.len())
            .ok_or_else(|| MizarError::InvalidInput("分卷总大小溢出".into()))?;
    }

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp_path = {
        let mut os = out_path.as_os_str().to_os_string();
        os.push(format!(".mizar_merge_tmp_{}", std::process::id()));
        PathBuf::from(os)
    };

    let merge_res: Result<(), MizarError> = (|| {
        let mut out = File::create(&tmp_path)?;
        let mut buf = vec![0u8; 1024 * 1024];
        let mut done_bytes = 0u64;
        let total_parts = parts.len();
        for (i, p) in parts.iter().enumerate() {
            let mut f = File::open(p)?;
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                out.write_all(&buf[..n])?;
                done_bytes += n as u64;
                if let Some(cb) = progress {
                    cb(ProgressEvent {
                        phase: "合并分卷压缩包".to_string(),
                        fraction: if total_bytes > 0 {
                            (done_bytes as f32 / total_bytes as f32).min(0.99)
                        } else {
                            0.99
                        },
                        done_bytes,
                        total_bytes,
                        detail: format!("正在合并分卷 {} / {total_parts}", i + 1),
                    });
                }
            }
        }
        out.flush()?;
        Ok(())
    })();

    if let Err(e) = merge_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if out_path.exists() {
        let _ = fs::remove_file(&out_path);
    }
    fs::rename(&tmp_path, &out_path)?;

    if let Some(cb) = progress {
        cb(ProgressEvent {
            phase: "合并分卷压缩包".to_string(),
            fraction: 1.0,
            done_bytes: total_bytes,
            total_bytes,
            detail: format!("已合并 {} 个分卷", parts.len()),
        });
    }

    Ok(MergeStats {
        first_part: parts[0].clone(),
        output_path: out_path,
        parts_merged: parts.len(),
        total_bytes,
        elapsed_ms: start.elapsed().as_millis(),
    })
}
