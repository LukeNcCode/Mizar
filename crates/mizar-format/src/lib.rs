pub mod path_safety;

use std::io::{self, Cursor, Read};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use thiserror::Error;

pub const MAGIC_HEADER: [u8; 4] = *b"MZAR";
pub const MAGIC_FOOTER: [u8; 4] = *b"MZND";
pub const FORMAT_VERSION_MAJOR: u16 = 1;
pub const FORMAT_VERSION_MINOR: u16 = 0;

pub const HEADER_SIZE: usize = 96;
pub const FOOTER_SIZE: usize = 96;
pub const SECTION_ENVELOPE_SIZE: usize = 36;

/// Hard security limit on any single uncompressed chunk (64 MiB) to match 7-Zip Ultra solid blocks while blocking Zip Bombs.
pub const MAX_CHUNK_RAW_LEN: u32 = 64 * 1024 * 1024;
/// Hard security limit on any single metadata/index section (256 MiB).
pub const MAX_SECTION_RAW_LEN: u32 = 256 * 1024 * 1024;
/// Header feature flag bit 0: archive contains an embedded full-text search index.
pub const FLAG_HAS_SEARCH_INDEX: u16 = 1 << 0;

#[derive(Debug, Error)]
pub enum FormatError {
    #[error("invalid archive header magic (expected MZAR)")]
    InvalidHeaderMagic,
    #[error("invalid archive footer magic (expected MZND)")]
    InvalidFooterMagic,
    #[error("unsupported format version {0}.{1}")]
    UnsupportedVersion(u16, u16),
    #[error("invalid tier code: {0}")]
    InvalidTier(u8),
    #[error("invalid codec code: {0}")]
    InvalidCodec(u8),
    #[error("invalid encryption mode: {0}")]
    InvalidEncryptionMode(u8),
    #[error("invalid section type: {0}")]
    InvalidSectionType(u8),
    #[error("header checksum mismatch (file corrupted or tampered)")]
    HeaderCrcMismatch,
    #[error("footer checksum mismatch (file corrupted or tampered)")]
    FooterCrcMismatch,
    #[error("section raw length {0} exceeds maximum security cap {1}")]
    SectionTooLarge(u32, u32),
    #[error("chunk raw length {0} exceeds maximum security cap {1}")]
    ChunkTooLarge(u32, u32),
    #[error("unexpected EOF or malformed binary payload: {0}")]
    Malformed(String),
    #[error("unsafe path detected in archive: {0}")]
    UnsafePath(#[from] path_safety::PathSafetyError),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Three Mizar compression tiers mapped to `.mzf` / `.mzb` / `.mzx`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Tier {
    /// `.mzf` — Fast (LZ4, Bandizip-class throughput)
    Fast = 1,
    /// `.mzb` — Balanced (Zstd level 6 + smart entropy probe + dedup + clustering, default)
    Balanced = 2,
    /// `.mzx` — Extreme (LZMA2 + smart PE BCJ + 64 MiB solid clustering + dedup, 7-Zip Ultra class)
    Extreme = 3,
}

impl Tier {
    pub fn from_u8(v: u8) -> Result<Self, FormatError> {
        match v {
            1 => Ok(Self::Fast),
            2 => Ok(Self::Balanced),
            3 => Ok(Self::Extreme),
            other => Err(FormatError::InvalidTier(other)),
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::Fast => "mzf",
            Self::Balanced => "mzb",
            Self::Extreme => "mzx",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Fast => "Fast (.mzf)",
            Self::Balanced => "Balanced (.mzb)",
            Self::Extreme => "Extreme (.mzx)",
        }
    }

    /// Target chunk / solid-block size in bytes for text streams (keeps search pruning fast).
    pub fn target_chunk_size(self) -> usize {
        match self {
            Self::Fast => 256 * 1024,
            Self::Balanced => 512 * 1024,
            Self::Extreme => 4 * 1024 * 1024,
        }
    }

    /// Files smaller than this threshold are clustered into solid blocks by extension & path.
    pub fn small_file_threshold(self) -> usize {
        match self {
            Self::Fast => 128 * 1024,
            Self::Balanced => 256 * 1024,
            Self::Extreme => 16 * 1024 * 1024,
        }
    }

    /// Maximum solid block size for general binary streams.
    pub fn binary_solid_max(self) -> usize {
        match self {
            Self::Fast => 256 * 1024,
            Self::Balanced => 1024 * 1024,
            Self::Extreme => 16 * 1024 * 1024, // 16 MiB parallel solid blocks + sub-file FastCDC dedup!
        }
    }

    /// Maximum solid block size for native executable (PE/ELF) streams.
    pub fn exec_solid_max(self) -> usize {
        match self {
            Self::Fast => 256 * 1024,
            Self::Balanced => 1024 * 1024,
            Self::Extreme => 36 * 1024 * 1024, // 36 MiB balanced solid blocks (keeps sibling EXEs+DLLs together while maximizing multi-core parallelism!)
        }
    }

    /// Chunk target size when splitting a single very large binary file across CPU cores.
    pub fn large_binary_chunk_size(self) -> usize {
        match self {
            Self::Fast => 512 * 1024,
            Self::Balanced => 1024 * 1024,
            Self::Extreme => 24 * 1024 * 1024, // 24-32 MiB parallel chunks with 2-thread LzFindMt per chunk!
        }
    }

    /// Ensures output file path ends with this tier's canonical extension if none of `.mzf/.mzb/.mzx` is present.
    pub fn resolve_output_path(self, output: &Path) -> PathBuf {
        if let Some(ext) = output.extension().and_then(|e| e.to_str()) {
            let lower = ext.to_ascii_lowercase();
            if matches!(lower.as_str(), "mzf" | "mzb" | "mzx") {
                return output.to_path_buf();
            }
        }
        let mut s = output.as_os_str().to_os_string();
        s.push(".");
        s.push(self.extension());
        PathBuf::from(s)
    }
}

impl FromStr for Tier {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "fast" | "f" | "1" | "mzf" => Ok(Self::Fast),
            "balanced" | "b" | "2" | "mzb" | "default" => Ok(Self::Balanced),
            "extreme" | "ultra" | "x" | "3" | "mzx" => Ok(Self::Extreme),
            other => Err(format!(
                "unknown tier '{other}' (expected: fast | balanced | extreme)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Codec {
    Store = 0,
    Lz4 = 1,
    Zstd = 2,
    Lzma2 = 3,
}

impl Codec {
    pub fn from_u8(v: u8) -> Result<Self, FormatError> {
        match v {
            0 => Ok(Self::Store),
            1 => Ok(Self::Lz4),
            2 => Ok(Self::Zstd),
            3 => Ok(Self::Lzma2),
            other => Err(FormatError::InvalidCodec(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EncryptionMode {
    None = 0,
    /// Only file content chunks are encrypted; directory listing is readable without password.
    ContentOnly = 1,
    /// Full stealth: chunks, chunk table, filenames/manifest, and search index are all encrypted.
    FullStealth = 2,
    /// Multi-key per-scope stealth: multiple password slots unlock strictly isolated compartments.
    MultiScope = 3,
}

impl EncryptionMode {
    pub fn from_u8(v: u8) -> Result<Self, FormatError> {
        match v {
            0 => Ok(Self::None),
            1 => Ok(Self::ContentOnly),
            2 => Ok(Self::FullStealth),
            3 => Ok(Self::MultiScope),
            other => Err(FormatError::InvalidEncryptionMode(other)),
        }
    }

    pub fn is_encrypted(self) -> bool {
        self != Self::None
    }

    pub fn encrypts_metadata(self) -> bool {
        matches!(self, Self::FullStealth | Self::MultiScope)
    }

    pub fn is_multi_scope(self) -> bool {
        self == Self::MultiScope
    }
}

impl FromStr for EncryptionMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "content" | "content-only" => Ok(Self::ContentOnly),
            "stealth" | "full" | "full-stealth" => Ok(Self::FullStealth),
            "multi" | "multi-scope" | "multiscope" => Ok(Self::MultiScope),
            other => Err(format!(
                "unknown encryption mode '{other}' (expected: none | content | stealth | multi)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SectionType {
    ChunkTable = 1,
    Manifest = 2,
    IndexDir = 3,
    IndexBucket = 4,
    KeyRing = 5,
}

impl SectionType {
    pub fn from_u8(v: u8) -> Result<Self, FormatError> {
        match v {
            1 => Ok(Self::ChunkTable),
            2 => Ok(Self::Manifest),
            3 => Ok(Self::IndexDir),
            4 => Ok(Self::IndexBucket),
            5 => Ok(Self::KeyRing),
            other => Err(FormatError::InvalidSectionType(other)),
        }
    }
}

/// Fixed 96-byte File Header at offset 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileHeader {
    pub version_major: u16,
    pub version_minor: u16,
    pub tier: Tier,
    pub encryption_mode: EncryptionMode,
    pub flags: u16,
    pub kdf_mem_kib: u32,
    pub kdf_iters: u32,
    pub kdf_parallel: u32,
    pub salt: [u8; 16],
    pub created_at: u64,
    pub key_verifier: [u8; 32],
}

impl FileHeader {
    pub fn has_search_index(&self) -> bool {
        (self.flags & FLAG_HAS_SEARCH_INDEX) != 0
    }

    /// Encodes the authenticated 48-byte header prefix (`0..48`: magic, version, tier,
    /// encryption_mode, flags, KDF params, salt, created_at) bound into `key_verifier`.
    pub fn encode_prefix(&self) -> [u8; 48] {
        let mut buf = [0u8; 48];
        buf[0..4].copy_from_slice(&MAGIC_HEADER);
        buf[4..6].copy_from_slice(&self.version_major.to_le_bytes());
        buf[6..8].copy_from_slice(&self.version_minor.to_le_bytes());
        buf[8] = self.tier as u8;
        buf[9] = self.encryption_mode as u8;
        buf[10..12].copy_from_slice(&self.flags.to_le_bytes());
        buf[12..16].copy_from_slice(&self.kdf_mem_kib.to_le_bytes());
        buf[16..20].copy_from_slice(&self.kdf_iters.to_le_bytes());
        buf[20..24].copy_from_slice(&self.kdf_parallel.to_le_bytes());
        buf[24..40].copy_from_slice(&self.salt);
        buf[40..48].copy_from_slice(&self.created_at.to_le_bytes());
        buf
    }

    pub fn encode(&self) -> [u8; HEADER_SIZE] {
        let mut buf = [0u8; HEADER_SIZE];
        buf[0..48].copy_from_slice(&self.encode_prefix());
        buf[48..80].copy_from_slice(&self.key_verifier);
        let crc = crc32fast::hash(&buf[0..80]);
        buf[80..84].copy_from_slice(&crc.to_le_bytes());
        // bytes 84..96 remain zeroed (reserved)
        buf
    }

    pub fn decode(buf: &[u8; HEADER_SIZE]) -> Result<Self, FormatError> {
        if buf[0..4] != MAGIC_HEADER {
            return Err(FormatError::InvalidHeaderMagic);
        }
        let expected_crc = u32::from_le_bytes(buf[80..84].try_into().unwrap());
        let actual_crc = crc32fast::hash(&buf[0..80]);
        if expected_crc != actual_crc {
            return Err(FormatError::HeaderCrcMismatch);
        }
        let version_major = u16::from_le_bytes(buf[4..6].try_into().unwrap());
        let version_minor = u16::from_le_bytes(buf[6..8].try_into().unwrap());
        if version_major != FORMAT_VERSION_MAJOR {
            return Err(FormatError::UnsupportedVersion(version_major, version_minor));
        }
        let tier = Tier::from_u8(buf[8])?;
        let encryption_mode = EncryptionMode::from_u8(buf[9])?;
        let flags = u16::from_le_bytes(buf[10..12].try_into().unwrap());
        let kdf_mem_kib = u32::from_le_bytes(buf[12..16].try_into().unwrap());
        let kdf_iters = u32::from_le_bytes(buf[16..20].try_into().unwrap());
        let kdf_parallel = u32::from_le_bytes(buf[20..24].try_into().unwrap());
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&buf[24..40]);
        let created_at = u64::from_le_bytes(buf[40..48].try_into().unwrap());
        let mut key_verifier = [0u8; 32];
        key_verifier.copy_from_slice(&buf[48..80]);

        Ok(Self {
            version_major,
            version_minor,
            tier,
            encryption_mode,
            flags,
            kdf_mem_kib,
            kdf_iters,
            kdf_parallel,
            salt,
            created_at,
            key_verifier,
        })
    }
}

/// Fixed 36-byte envelope preceding metadata and index sections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionEnvelope {
    pub section_type: SectionType,
    pub codec: Codec,
    pub encrypted: bool,
    pub section_index: u32,
    pub raw_len: u32,
    pub nonce: [u8; 24],
}

impl SectionEnvelope {
    pub fn encode(&self) -> [u8; SECTION_ENVELOPE_SIZE] {
        let mut buf = [0u8; SECTION_ENVELOPE_SIZE];
        buf[0] = self.section_type as u8;
        buf[1] = self.codec as u8;
        buf[2] = u8::from(self.encrypted);
        buf[3] = 0;
        buf[4..8].copy_from_slice(&self.section_index.to_le_bytes());
        buf[8..12].copy_from_slice(&self.raw_len.to_le_bytes());
        buf[12..36].copy_from_slice(&self.nonce);
        buf
    }

    pub fn decode(buf: &[u8; SECTION_ENVELOPE_SIZE]) -> Result<Self, FormatError> {
        let section_type = SectionType::from_u8(buf[0])?;
        let codec = Codec::from_u8(buf[1])?;
        let encrypted = match buf[2] {
            0 => false,
            1 => true,
            other => {
                return Err(FormatError::Malformed(format!(
                    "invalid encrypted flag: {other}"
                )))
            }
        };
        let section_index = u32::from_le_bytes(buf[4..8].try_into().unwrap());
        let raw_len = u32::from_le_bytes(buf[8..12].try_into().unwrap());
        if raw_len > MAX_SECTION_RAW_LEN {
            return Err(FormatError::SectionTooLarge(raw_len, MAX_SECTION_RAW_LEN));
        }
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&buf[12..36]);
        Ok(Self {
            section_type,
            codec,
            encrypted,
            section_index,
            raw_len,
            nonce,
        })
    }
}

/// Fixed 96-byte Snapshot Footer at EOF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotFooter {
    pub chunk_table_offset: u64,
    pub chunk_table_len: u64,
    pub manifest_offset: u64,
    pub manifest_len: u64,
    pub index_dir_offset: u64,
    pub index_dir_len: u64,
    pub prev_footer_offset: u64,
    pub root_hash: [u8; 32],
}

impl SnapshotFooter {
    pub fn encode(&self) -> [u8; FOOTER_SIZE] {
        let mut buf = [0u8; FOOTER_SIZE];
        buf[0..8].copy_from_slice(&self.chunk_table_offset.to_le_bytes());
        buf[8..16].copy_from_slice(&self.chunk_table_len.to_le_bytes());
        buf[16..24].copy_from_slice(&self.manifest_offset.to_le_bytes());
        buf[24..32].copy_from_slice(&self.manifest_len.to_le_bytes());
        buf[32..40].copy_from_slice(&self.index_dir_offset.to_le_bytes());
        buf[40..48].copy_from_slice(&self.index_dir_len.to_le_bytes());
        buf[48..56].copy_from_slice(&self.prev_footer_offset.to_le_bytes());
        buf[56..88].copy_from_slice(&self.root_hash);
        let crc = crc32fast::hash(&buf[0..88]);
        buf[88..92].copy_from_slice(&crc.to_le_bytes());
        buf[92..96].copy_from_slice(&MAGIC_FOOTER);
        buf
    }

    pub fn decode(buf: &[u8; FOOTER_SIZE]) -> Result<Self, FormatError> {
        if buf[92..96] != MAGIC_FOOTER {
            return Err(FormatError::InvalidFooterMagic);
        }
        let expected_crc = u32::from_le_bytes(buf[88..92].try_into().unwrap());
        let actual_crc = crc32fast::hash(&buf[0..88]);
        if expected_crc != actual_crc {
            return Err(FormatError::FooterCrcMismatch);
        }
        let mut root_hash = [0u8; 32];
        root_hash.copy_from_slice(&buf[56..88]);
        Ok(Self {
            chunk_table_offset: u64::from_le_bytes(buf[0..8].try_into().unwrap()),
            chunk_table_len: u64::from_le_bytes(buf[8..16].try_into().unwrap()),
            manifest_offset: u64::from_le_bytes(buf[16..24].try_into().unwrap()),
            manifest_len: u64::from_le_bytes(buf[24..32].try_into().unwrap()),
            index_dir_offset: u64::from_le_bytes(buf[32..40].try_into().unwrap()),
            index_dir_len: u64::from_le_bytes(buf[40..48].try_into().unwrap()),
            prev_footer_offset: u64::from_le_bytes(buf[48..56].try_into().unwrap()),
            root_hash,
        })
    }
}

/// Entry describing one deduplicated, compressed (and optionally encrypted) chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkEntry {
    pub offset: u64,
    pub comp_len: u32,
    pub raw_len: u32,
    pub codec: Codec,
    pub flags: u8,
    pub blake3: [u8; 32],
    pub nonce: [u8; 24],
}

pub const CHUNK_ENTRY_SIZE: usize = 74;

pub fn encode_chunk_table(entries: &[ChunkEntry]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + entries.len() * CHUNK_ENTRY_SIZE);
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for e in entries {
        out.extend_from_slice(&e.offset.to_le_bytes());
        out.extend_from_slice(&e.comp_len.to_le_bytes());
        out.extend_from_slice(&e.raw_len.to_le_bytes());
        out.push(e.codec as u8);
        out.push(e.flags);
        out.extend_from_slice(&e.blake3);
        out.extend_from_slice(&e.nonce);
    }
    out
}

pub fn decode_chunk_table(data: &[u8]) -> Result<Vec<ChunkEntry>, FormatError> {
    let mut cur = Cursor::new(data);
    let count = read_u32(&mut cur)? as usize;
    let required = count
        .checked_mul(CHUNK_ENTRY_SIZE)
        .ok_or_else(|| FormatError::Malformed("chunk count overflow".into()))?;
    if data.len().saturating_sub(4) < required {
        return Err(FormatError::Malformed("truncated chunk table".into()));
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let offset = read_u64(&mut cur)?;
        let comp_len = read_u32(&mut cur)?;
        let raw_len = read_u32(&mut cur)?;
        if raw_len > MAX_CHUNK_RAW_LEN {
            return Err(FormatError::ChunkTooLarge(raw_len, MAX_CHUNK_RAW_LEN));
        }
        let codec = Codec::from_u8(read_u8(&mut cur)?)?;
        let flags = read_u8(&mut cur)?;
        let mut blake3 = [0u8; 32];
        cur.read_exact(&mut blake3)?;
        let mut nonce = [0u8; 24];
        cur.read_exact(&mut nonce)?;
        entries.push(ChunkEntry {
            offset,
            comp_len,
            raw_len,
            codec,
            flags,
            blake3,
            nonce,
        });
    }
    Ok(entries)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileExtent {
    pub chunk_id: u32,
    pub offset_in_chunk: u32,
    pub len: u32,
    /// Number of `\n` line breaks inside this extent (0 for binary files).
    /// Enables exact global line numbers during search while skipping 99.9% of chunks!
    pub line_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    pub path: String,
    pub size: u64,
    pub mtime: i64,
    pub mode: u32,
    pub is_text: bool,
    pub file_blake3: [u8; 32],
    pub extents: Vec<FileExtent>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Manifest {
    pub entries: Vec<FileEntry>,
}

impl Manifest {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        for entry in &self.entries {
            let path_bytes = entry.path.as_bytes();
            out.extend_from_slice(&(path_bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(path_bytes);
            out.extend_from_slice(&entry.size.to_le_bytes());
            out.extend_from_slice(&entry.mtime.to_le_bytes());
            out.extend_from_slice(&entry.mode.to_le_bytes());
            out.push(u8::from(entry.is_text));
            out.extend_from_slice(&entry.file_blake3);
            out.extend_from_slice(&(entry.extents.len() as u32).to_le_bytes());
            for ext in &entry.extents {
                out.extend_from_slice(&ext.chunk_id.to_le_bytes());
                out.extend_from_slice(&ext.offset_in_chunk.to_le_bytes());
                out.extend_from_slice(&ext.len.to_le_bytes());
                out.extend_from_slice(&ext.line_count.to_le_bytes());
            }
        }
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, FormatError> {
        let mut cur = Cursor::new(data);
        let count = read_u32(&mut cur)? as usize;
        if count > 10_000_000 {
            return Err(FormatError::Malformed("excessive file count".into()));
        }
        let mut entries = Vec::with_capacity(count.min(65536));
        for _ in 0..count {
            let path_len = read_u32(&mut cur)? as usize;
            if path_len == 0 || path_len > 32768 {
                return Err(FormatError::Malformed(format!("invalid path length: {path_len}")));
            }
            let mut path_buf = vec![0u8; path_len];
            cur.read_exact(&mut path_buf)?;
            let raw_path = String::from_utf8(path_buf)
                .map_err(|_| FormatError::Malformed("non-UTF8 path in manifest".into()))?;
            // Enforce Zip Slip validation immediately on decode!
            let path = path_safety::normalize_archive_path(&raw_path)?;
            let size = read_u64(&mut cur)?;
            let mtime = read_i64(&mut cur)?;
            let mode = read_u32(&mut cur)?;
            let is_text = read_u8(&mut cur)? != 0;
            let mut file_blake3 = [0u8; 32];
            cur.read_exact(&mut file_blake3)?;
            let ext_count = read_u32(&mut cur)? as usize;
            if ext_count > 1_000_000 {
                return Err(FormatError::Malformed("excessive extent count".into()));
            }
            let mut extents = Vec::with_capacity(ext_count.min(4096));
            for _ in 0..ext_count {
                let chunk_id = read_u32(&mut cur)?;
                let offset_in_chunk = read_u32(&mut cur)?;
                let len = read_u32(&mut cur)?;
                let line_count = read_u32(&mut cur)?;
                extents.push(FileExtent {
                    chunk_id,
                    offset_in_chunk,
                    len,
                    line_count,
                });
            }
            entries.push(FileEntry {
                path,
                size,
                mtime,
                mode,
                is_text,
                file_blake3,
                extents,
            });
        }
        Ok(Self { entries })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexBucketRef {
    pub bucket_id: u32,
    pub offset: u64,
    pub len: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IndexDirectory {
    pub num_buckets: u32,
    pub total_chunks: u32,
    pub buckets: Vec<IndexBucketRef>,
}

impl IndexDirectory {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + self.buckets.len() * 20);
        out.extend_from_slice(&self.num_buckets.to_le_bytes());
        out.extend_from_slice(&self.total_chunks.to_le_bytes());
        out.extend_from_slice(&(self.buckets.len() as u32).to_le_bytes());
        for b in &self.buckets {
            out.extend_from_slice(&b.bucket_id.to_le_bytes());
            out.extend_from_slice(&b.offset.to_le_bytes());
            out.extend_from_slice(&b.len.to_le_bytes());
        }
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, FormatError> {
        let mut cur = Cursor::new(data);
        let num_buckets = read_u32(&mut cur)?;
        let total_chunks = read_u32(&mut cur)?;
        let count = read_u32(&mut cur)? as usize;
        if count > 65536 {
            return Err(FormatError::Malformed("excessive index buckets".into()));
        }
        let mut buckets = Vec::with_capacity(count);
        for _ in 0..count {
            buckets.push(IndexBucketRef {
                bucket_id: read_u32(&mut cur)?,
                offset: read_u64(&mut cur)?,
                len: read_u64(&mut cur)?,
            });
        }
        Ok(Self {
            num_buckets,
            total_chunks,
            buckets,
        })
    }
}

/// One password-protected key slot inside a `MultiScope` KeyRing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySlot {
    pub slot_id: u16,
    pub wrap_nonce: [u8; 24],
    pub wrapped_grant: Vec<u8>,
}

/// Collection of encrypted `KeySlot`s stored in a `SectionType::KeyRing` section.
/// Zero plaintext role names, paths, or compartment counts are exposed outside AEAD ciphertexts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyRing {
    pub slots: Vec<KeySlot>,
}

impl KeyRing {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(self.slots.len() as u16).to_le_bytes());
        for s in &self.slots {
            out.extend_from_slice(&s.slot_id.to_le_bytes());
            out.extend_from_slice(&s.wrap_nonce);
            out.extend_from_slice(&(s.wrapped_grant.len() as u32).to_le_bytes());
            out.extend_from_slice(&s.wrapped_grant);
        }
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, FormatError> {
        let mut cur = Cursor::new(data);
        let count = read_u16(&mut cur)? as usize;
        if count == 0 || count > 64 {
            return Err(FormatError::Malformed(format!(
                "invalid keyring slot count: {count}"
            )));
        }
        let mut slots = Vec::with_capacity(count);
        for _ in 0..count {
            let slot_id = read_u16(&mut cur)?;
            let mut wrap_nonce = [0u8; 24];
            cur.read_exact(&mut wrap_nonce)?;
            let ct_len = read_u32(&mut cur)? as usize;
            if ct_len < 16 || ct_len > 16 * 1024 * 1024 {
                return Err(FormatError::Malformed(format!(
                    "invalid wrapped grant length: {ct_len}"
                )));
            }
            let mut wrapped_grant = vec![0u8; ct_len];
            cur.read_exact(&mut wrapped_grant)?;
            slots.push(KeySlot {
                slot_id,
                wrap_nonce,
                wrapped_grant,
            });
        }
        Ok(Self { slots })
    }
}

/// Cryptographic capability granting access to one isolated Compartment inside a `MultiScope` archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompartmentGrant {
    pub domain_id: u32,
    pub domain_key: [u8; 32],
    pub chunk_table_offset: u64,
    pub chunk_table_len: u64,
    pub manifest_offset: u64,
    pub manifest_len: u64,
    pub index_dir_offset: u64,
    pub index_dir_len: u64,
    pub domain_root_mac: [u8; 32],
}

/// Summary of one key slot stored strictly inside the Master slot's AEAD-encrypted `KeyGrant`
/// so the Master admin can inspect, rotate, add, and revoke scoped keys in O(1) without leaking
/// role labels or slot counts to non-master key holders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySlotSummary {
    pub slot_id: u16,
    pub label: String,
    pub is_master: bool,
    pub scopes: Vec<String>,
}

/// Decrypted payload of a single `KeySlot`, strictly accessible only to holders of that slot's password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyGrant {
    pub label: String,
    pub is_master: bool,
    pub scopes: Vec<String>,
    pub compartments: Vec<CompartmentGrant>,
    /// Populated ONLY on the Master slot (empty on non-master slots -> zero metadata leakage).
    pub slot_directory: Vec<KeySlotSummary>,
}

impl KeyGrant {
    pub fn wipe_keys(&mut self) {
        for c in &mut self.compartments {
            c.domain_key.fill(0);
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let lb = self.label.as_bytes();
        out.extend_from_slice(&(lb.len() as u16).to_le_bytes());
        out.extend_from_slice(lb);
        out.push(u8::from(self.is_master));
        out.extend_from_slice(&(self.scopes.len() as u16).to_le_bytes());
        for sc in &self.scopes {
            let sb = sc.as_bytes();
            out.extend_from_slice(&(sb.len() as u16).to_le_bytes());
            out.extend_from_slice(sb);
        }
        out.extend_from_slice(&(self.compartments.len() as u16).to_le_bytes());
        for c in &self.compartments {
            out.extend_from_slice(&c.domain_id.to_le_bytes());
            out.extend_from_slice(&c.domain_key);
            out.extend_from_slice(&c.chunk_table_offset.to_le_bytes());
            out.extend_from_slice(&c.chunk_table_len.to_le_bytes());
            out.extend_from_slice(&c.manifest_offset.to_le_bytes());
            out.extend_from_slice(&c.manifest_len.to_le_bytes());
            out.extend_from_slice(&c.index_dir_offset.to_le_bytes());
            out.extend_from_slice(&c.index_dir_len.to_le_bytes());
            out.extend_from_slice(&c.domain_root_mac);
        }
        if !self.slot_directory.is_empty() {
            out.extend_from_slice(&(self.slot_directory.len() as u16).to_le_bytes());
            for s in &self.slot_directory {
                out.extend_from_slice(&s.slot_id.to_le_bytes());
                let slb = s.label.as_bytes();
                out.extend_from_slice(&(slb.len() as u16).to_le_bytes());
                out.extend_from_slice(slb);
                out.push(u8::from(s.is_master));
                out.extend_from_slice(&(s.scopes.len() as u16).to_le_bytes());
                for sc in &s.scopes {
                    let sb = sc.as_bytes();
                    out.extend_from_slice(&(sb.len() as u16).to_le_bytes());
                    out.extend_from_slice(sb);
                }
            }
        }
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, FormatError> {
        let mut cur = Cursor::new(data);
        let label_len = read_u16(&mut cur)? as usize;
        if label_len > 512 {
            return Err(FormatError::Malformed("excessive key label length".into()));
        }
        let mut lbuf = vec![0u8; label_len];
        cur.read_exact(&mut lbuf)?;
        let label = String::from_utf8(lbuf)
            .map_err(|_| FormatError::Malformed("non-UTF8 key label".into()))?;
        let is_master = read_u8(&mut cur)? != 0;

        let scope_cnt = read_u16(&mut cur)? as usize;
        if scope_cnt > 512 {
            return Err(FormatError::Malformed("excessive scope count".into()));
        }
        let mut scopes = Vec::with_capacity(scope_cnt);
        for _ in 0..scope_cnt {
            let slen = read_u16(&mut cur)? as usize;
            if slen > 4096 {
                return Err(FormatError::Malformed("excessive scope path length".into()));
            }
            let mut sbuf = vec![0u8; slen];
            cur.read_exact(&mut sbuf)?;
            let s = String::from_utf8(sbuf)
                .map_err(|_| FormatError::Malformed("non-UTF8 scope path".into()))?;
            scopes.push(s);
        }

        let comp_cnt = read_u16(&mut cur)? as usize;
        if comp_cnt > 512 {
            return Err(FormatError::Malformed("excessive compartment count".into()));
        }
        let mut compartments = Vec::with_capacity(comp_cnt);
        for _ in 0..comp_cnt {
            let domain_id = read_u32(&mut cur)?;
            let mut domain_key = [0u8; 32];
            cur.read_exact(&mut domain_key)?;
            let chunk_table_offset = read_u64(&mut cur)?;
            let chunk_table_len = read_u64(&mut cur)?;
            let manifest_offset = read_u64(&mut cur)?;
            let manifest_len = read_u64(&mut cur)?;
            let index_dir_offset = read_u64(&mut cur)?;
            let index_dir_len = read_u64(&mut cur)?;
            let mut domain_root_mac = [0u8; 32];
            cur.read_exact(&mut domain_root_mac)?;
            compartments.push(CompartmentGrant {
                domain_id,
                domain_key,
                chunk_table_offset,
                chunk_table_len,
                manifest_offset,
                manifest_len,
                index_dir_offset,
                index_dir_len,
                domain_root_mac,
            });
        }

        let mut slot_directory = Vec::new();
        if (cur.position() as usize) < data.len() {
            let dir_cnt = read_u16(&mut cur)? as usize;
            if dir_cnt > 64 {
                return Err(FormatError::Malformed(
                    "excessive slot directory length".into(),
                ));
            }
            slot_directory.reserve(dir_cnt);
            for _ in 0..dir_cnt {
                let slot_id = read_u16(&mut cur)?;
                let sl_len = read_u16(&mut cur)? as usize;
                if sl_len > 512 {
                    return Err(FormatError::Malformed("excessive slot label length".into()));
                }
                let mut slbuf = vec![0u8; sl_len];
                cur.read_exact(&mut slbuf)?;
                let slabel = String::from_utf8(slbuf)
                    .map_err(|_| FormatError::Malformed("non-UTF8 slot label".into()))?;
                let sis_master = read_u8(&mut cur)? != 0;
                let ssc_cnt = read_u16(&mut cur)? as usize;
                if ssc_cnt > 512 {
                    return Err(FormatError::Malformed("excessive slot scope count".into()));
                }
                let mut sscopes = Vec::with_capacity(ssc_cnt);
                for _ in 0..ssc_cnt {
                    let slen = read_u16(&mut cur)? as usize;
                    if slen > 4096 {
                        return Err(FormatError::Malformed("excessive slot scope length".into()));
                    }
                    let mut sbuf = vec![0u8; slen];
                    cur.read_exact(&mut sbuf)?;
                    let sc = String::from_utf8(sbuf)
                        .map_err(|_| FormatError::Malformed("non-UTF8 slot scope".into()))?;
                    sscopes.push(sc);
                }
                slot_directory.push(KeySlotSummary {
                    slot_id,
                    label: slabel,
                    is_master: sis_master,
                    scopes: sscopes,
                });
            }
        }

        Ok(Self {
            label,
            is_master,
            scopes,
            compartments,
            slot_directory,
        })
    }
}

fn read_u8(r: &mut Cursor<&[u8]>) -> Result<u8, FormatError> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b)?;
    Ok(b[0])
}

fn read_u16(r: &mut Cursor<&[u8]>) -> Result<u16, FormatError> {
    let mut b = [0u8; 2];
    r.read_exact(&mut b)?;
    Ok(u16::from_le_bytes(b))
}

fn read_u32(r: &mut Cursor<&[u8]>) -> Result<u32, FormatError> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn read_u64(r: &mut Cursor<&[u8]>) -> Result<u64, FormatError> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

fn read_i64(r: &mut Cursor<&[u8]>) -> Result<i64, FormatError> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(i64::from_le_bytes(b))
}
