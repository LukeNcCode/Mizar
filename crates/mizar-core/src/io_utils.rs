use std::collections::{BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use mizar_chunk::{compress_section_block, decompress_section_block, is_incompressible_extension};
use mizar_crypto::MasterKeys;
use mizar_format::path_safety::normalize_archive_path;
use mizar_format::{
    FormatError, SectionEnvelope, SectionType, HEADER_SIZE, SECTION_ENVELOPE_SIZE,
};
use walkdir::WalkDir;

use crate::types::{MizarError, RemoteStats};

/// Never removes files or directories that already existed before extraction started.
pub(crate) struct ExtractRollbackGuard {
    inner: Mutex<ExtractRollbackInner>,
}

struct ExtractRollbackInner {
    committed: bool,
    created_files: Vec<PathBuf>,
    created_dirs: Vec<PathBuf>,
    seen_dirs: HashSet<PathBuf>,
}

impl ExtractRollbackGuard {
    pub(crate) fn new() -> Self {
        Self {
            inner: Mutex::new(ExtractRollbackInner {
                committed: false,
                created_files: Vec::new(),
                created_dirs: Vec::new(),
                seen_dirs: HashSet::new(),
            }),
        }
    }

    pub(crate) fn create_dir_all(&self, dir: &Path) -> io::Result<()> {
        if dir.as_os_str().is_empty() || dir.exists() {
            return Ok(());
        }
        let mut missing = Vec::new();
        let mut cur = Some(dir);
        while let Some(p) = cur {
            if p.as_os_str().is_empty() || p.exists() {
                break;
            }
            missing.push(p.to_path_buf());
            cur = p.parent();
        }
        missing.reverse(); // shallowest -> deepest
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            for d in &missing {
                if g.seen_dirs.insert(d.clone()) {
                    g.created_dirs.push(d.clone());
                }
            }
        }
        fs::create_dir_all(dir)
    }

    pub(crate) fn track_file_if_new(&self, path: &Path) {
        if !path.exists() {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.created_files.push(path.to_path_buf());
        }
    }

    pub(crate) fn commit(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.committed = true;
    }
}

impl Drop for ExtractRollbackGuard {
    fn drop(&mut self) {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.committed {
            return;
        }
        for f in g.created_files.iter().rev() {
            let _ = fs::remove_file(f);
        }
        // Remove deepest newly created directories first; `remove_dir` only removes empty dirs.
        for d in g.created_dirs.iter().rev() {
            let _ = fs::remove_dir(d);
        }
    }
}

/// Transfer & caching statistics for remote HTTP/WebDAV Range archives.

pub trait ArchiveReader: Send + Sync {
    fn len(&self) -> u64;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()>;
    fn remote_stats(&self) -> Option<RemoteStats> {
        None
    }
    fn volume_count(&self) -> usize {
        1
    }
}

pub(crate) struct FileArchiveReader {
    file: File,
    len: u64,
}

impl FileArchiveReader {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        Ok(Self { file, len })
    }
}

impl ArchiveReader for FileArchiveReader {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        #[cfg(windows)]
        {
            use std::os::windows::fs::FileExt;
            let mut filled = 0usize;
            while filled < buf.len() {
                let n = self
                    .file
                    .seek_read(&mut buf[filled..], offset + filled as u64)?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF reading archive file",
                    ));
                }
                filled += n;
            }
            Ok(())
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.file.read_exact_at(buf, offset)
        }
        #[cfg(not(any(windows, unix)))]
        {
            use std::io::{Read, Seek, SeekFrom};
            let mut cloned = self.file.try_clone()?;
            cloned.seek(SeekFrom::Start(offset))?;
            cloned.read_exact(buf)
        }
    }
}


pub(crate) enum InputDataSource {
    Disk(PathBuf),
    Memory(Vec<u8>),
}

pub(crate) struct InputFileItem {
    pub(crate) source: InputDataSource,
    pub(crate) archive_path: String,
    pub(crate) size: u64,
    pub(crate) mtime: i64,
    pub(crate) incompressible: bool,
    pub(crate) ext_key: String,
}

/// An in-memory file payload for zero-disk-temp streaming conversion into Mizar format.

pub(crate) fn atomic_rename_new_file(src: &Path, dst: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
        extern "system" {
            fn MoveFileExW(
                lp_existing_file_name: *const u16,
                lp_new_file_name: *const u16,
                dw_flags: u32,
            ) -> i32;
        }
        let src_w: Vec<u16> = src.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let ok = unsafe {
            MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), MOVEFILE_REPLACE_EXISTING)
        };
        if ok != 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dst)
    }
}

pub(crate) fn atomic_replace_file(src: &Path, dst: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
        const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
        extern "system" {
            fn MoveFileExW(
                lp_existing_file_name: *const u16,
                lp_new_file_name: *const u16,
                dw_flags: u32,
            ) -> i32;
        }
        let src_w: Vec<u16> = src.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let ok = unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok != 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dst)
    }
}

pub(crate) fn compute_root_hash(
    header: &[u8; HEADER_SIZE],
    ct_section: &[u8],
    mf_section: &[u8],
    idx_dir_section: &[u8],
    prev_footer_offset: u64,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"mizar-v1-root");
    hasher.update(header);
    hasher.update(blake3::hash(ct_section).as_bytes());
    hasher.update(blake3::hash(mf_section).as_bytes());
    hasher.update(blake3::hash(idx_dir_section).as_bytes());
    hasher.update(&prev_footer_offset.to_le_bytes());
    *hasher.finalize().as_bytes()
}

pub(crate) fn encode_section_bytes(
    section_type: SectionType,
    section_index: u32,
    raw: &[u8],
    meta_keys: Option<&MasterKeys>,
) -> Result<Vec<u8>, MizarError> {
    let (codec, comp) = compress_section_block(raw)?;
    let raw_len = u32::try_from(raw.len()).map_err(|_| {
        MizarError::Format(FormatError::Malformed("section raw length exceeds u32".into()))
    })?;
    let (encrypted, nonce, payload) = if let Some(keys) = meta_keys {
        let (n, ct) = keys.encrypt_section(section_type, section_index, codec, raw_len, &comp)?;
        (true, n, ct)
    } else {
        (false, [0u8; 24], comp)
    };

    let env = SectionEnvelope {
        section_type,
        codec,
        encrypted,
        section_index,
        raw_len,
        nonce,
    };
    let mut full_bytes = Vec::with_capacity(SECTION_ENVELOPE_SIZE + payload.len());
    full_bytes.extend_from_slice(&env.encode());
    full_bytes.extend_from_slice(&payload);
    Ok(full_bytes)
}

pub(crate) fn write_section<W: Write>(
    file: &mut W,
    cursor: &mut u64,
    section_type: SectionType,
    section_index: u32,
    raw: &[u8],
    meta_keys: Option<&MasterKeys>,
) -> Result<(u64, Vec<u8>), MizarError> {
    let full_bytes = encode_section_bytes(section_type, section_index, raw, meta_keys)?;
    let offset = *cursor;
    file.write_all(&full_bytes)?;
    *cursor += full_bytes.len() as u64;
    Ok((offset, full_bytes))
}

pub(crate) fn decode_section(
    bytes: &[u8],
    expected_type: SectionType,
    expected_index: u32,
    meta_keys: Option<&MasterKeys>,
) -> Result<Vec<u8>, MizarError> {
    if bytes.len() < SECTION_ENVELOPE_SIZE {
        return Err(MizarError::Format(FormatError::Malformed(
            "section shorter than envelope".into(),
        )));
    }
    let env_arr: &[u8; SECTION_ENVELOPE_SIZE] = bytes[..SECTION_ENVELOPE_SIZE].try_into().unwrap();
    let env = SectionEnvelope::decode(env_arr)?;
    if env.section_type != expected_type || env.section_index != expected_index {
        return Err(MizarError::IntegrityFailed(
            "section type or index mismatch".into(),
        ));
    }
    // SECURITY (P0-1): In FullStealth mode (`meta_keys.is_some()`), strictly forbid unencrypted metadata sections
    // so an attacker cannot inject a crafted plaintext manifest/chunk table with `env.encrypted = 0`!
    if meta_keys.is_some() && !env.encrypted {
        return Err(MizarError::IntegrityFailed(
            "unencrypted metadata section is forbidden in FullStealth mode".into(),
        ));
    }
    let payload = &bytes[SECTION_ENVELOPE_SIZE..];
    let comp = if env.encrypted {
        let keys = meta_keys.ok_or(MizarError::PasswordRequired)?;
        keys.decrypt_section(
            env.section_type,
            env.section_index,
            env.codec,
            env.raw_len,
            &env.nonce,
            payload,
        )?
    } else {
        payload.to_vec()
    };
    let raw = decompress_section_block(&comp, env.codec, env.raw_len)?;
    Ok(raw)
}

pub(crate) fn collect_multiple_inputs(inputs: &[PathBuf]) -> Result<Vec<InputFileItem>, MizarError> {
    if inputs.len() == 1 {
        return collect_input_files(&inputs[0], None);
    }
    let mut all = Vec::new();
    let mut seen_paths = BTreeSet::new();
    for inp in inputs {
        let prefix = if inp.is_dir() {
            inp.file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.to_string())
        } else {
            None
        };
        for item in collect_input_files(inp, prefix.as_deref())? {
            if seen_paths.insert(item.archive_path.clone()) {
                all.push(item);
            }
        }
    }
    Ok(all)
}

pub(crate) fn collect_input_files(
    input: &Path,
    dir_prefix: Option<&str>,
) -> Result<Vec<InputFileItem>, MizarError> {
    let mut items = Vec::new();
    if input.is_file() {
        let meta = fs::metadata(input)?;
        let fname = input
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| MizarError::InvalidInput("non-UTF8 file name".into()))?;
        let archive_path = normalize_archive_path(fname).map_err(FormatError::from)?;
        let ext_key = input
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        items.push(InputFileItem {
            source: InputDataSource::Disk(input.to_path_buf()),
            archive_path: archive_path.clone(),
            size: meta.len(),
            mtime: file_mtime_unix(&meta),
            incompressible: is_incompressible_extension(&archive_path),
            ext_key,
        });
        return Ok(items);
    }

    for entry in WalkDir::new(input).follow_links(false) {
        let entry = entry.map_err(|e| MizarError::Io(io::Error::other(e)))?;
        if entry.file_type().is_symlink() || !entry.file_type().is_file() {
            continue;
        }
        let disk_path = entry.path().to_path_buf();
        let rel = disk_path
            .strip_prefix(input)
            .map_err(|_| MizarError::InvalidInput("failed to strip base prefix".into()))?;
        let rel_str = rel
            .to_str()
            .ok_or_else(|| MizarError::InvalidInput("non-UTF8 relative path".into()))?;
        let combined = match dir_prefix {
            Some(p) => format!("{p}/{rel_str}"),
            None => rel_str.to_string(),
        };
        let archive_path = normalize_archive_path(&combined).map_err(FormatError::from)?;
        let meta = entry.metadata().map_err(|e| MizarError::Io(io::Error::other(e)))?;
        let ext_key = disk_path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        items.push(InputFileItem {
            source: InputDataSource::Disk(disk_path),
            archive_path: archive_path.clone(),
            size: meta.len(),
            mtime: file_mtime_unix(&meta),
            incompressible: is_incompressible_extension(&archive_path),
            ext_key,
        });
    }
    Ok(items)
}

pub(crate) fn file_mtime_unix(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub(crate) fn make_temp_sibling(target: &Path) -> PathBuf {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();
    let mut s = target.as_os_str().to_os_string();
    s.push(format!(".mizar-{pid}-{nanos}.tmp"));
    PathBuf::from(s)
}

pub(crate) fn read_slice_checked(
    reader: &dyn ArchiveReader,
    archive_size: u64,
    offset: u64,
    len: u64,
) -> Result<Vec<u8>, MizarError> {
    let end = offset
        .checked_add(len)
        .ok_or_else(|| MizarError::Format(FormatError::Malformed("offset+len overflow".into())))?;
    if end > archive_size {
        return Err(MizarError::Format(FormatError::Malformed(format!(
            "section range {offset}..{end} exceeds file size {archive_size}"
        ))));
    }
    if len > 256 * 1024 * 1024 {
        return Err(MizarError::Format(FormatError::SectionTooLarge(
            len as u32,
            256 * 1024 * 1024,
        )));
    }
    let mut buf = vec![0u8; len as usize];
    reader.read_exact_at(offset, &mut buf)?;
    Ok(buf)
}
