//! Streaming PKWARE ZipCrypto writer with CSPRNG 11-byte encryption headers and O(1) RAM usage.
//!
//! Replaces `zip 2.6.1`'s `unstable::write::with_deprecated_encryption`, which hardcoded an
//! all-zero 11-byte encryption header (`[0u8; 11]`, trivially vulnerable to Biham–Kocher
//! known-plaintext recovery) and buffered entire compressed entries in RAM.

use std::fs::File;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use flate2::write::DeflateEncoder;
use flate2::Compression;
use mizar_chunk::is_incompressible_extension;
use zeroize::Zeroize;

use crate::{MizarError, ProgressCallback, ProgressEvent};

const ZIP64_LIMIT_U32: u64 = 0xFFFF_FFFF;
const ZIP64_LIMIT_U16: usize = 0xFFFF;
const ZIP64_PREEMPTIVE_THRESHOLD: u64 = 3_800_000_000;

const fn make_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 8 {
            if (c & 1) != 0 {
                c = 0xEDB8_8320 ^ (c >> 1);
            } else {
                c >>= 1;
            }
            j += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static CRC32_TABLE: [u32; 256] = make_crc32_table();

struct ZipCryptoState {
    k0: u32,
    k1: u32,
    k2: u32,
}

impl Drop for ZipCryptoState {
    fn drop(&mut self) {
        self.k0.zeroize();
        self.k1.zeroize();
        self.k2.zeroize();
    }
}

impl ZipCryptoState {
    fn from_password(password: &[u8]) -> Self {
        let mut st = Self {
            k0: 0x1234_5678,
            k1: 0x2345_6789,
            k2: 0x3456_7890,
        };
        for &b in password {
            st.update(b);
        }
        st
    }

    #[inline]
    fn crc32_step(crc: u32, byte: u8) -> u32 {
        (crc >> 8) ^ CRC32_TABLE[((crc as u8) ^ byte) as usize]
    }

    #[inline]
    fn update(&mut self, plain_byte: u8) {
        self.k0 = Self::crc32_step(self.k0, plain_byte);
        self.k1 = self
            .k1
            .wrapping_add(self.k0 & 0xFF)
            .wrapping_mul(134_775_813)
            .wrapping_add(1);
        self.k2 = Self::crc32_step(self.k2, (self.k1 >> 24) as u8);
    }

    #[inline]
    fn encrypt_byte(&mut self, plain_byte: u8) -> u8 {
        let temp = (self.k2 | 2) & 0xFFFF;
        let keystream = ((temp.wrapping_mul(temp ^ 1)) >> 8) as u8;
        self.update(plain_byte);
        plain_byte ^ keystream
    }
}

struct StreamingZipCryptoWriter<'a, W: Write> {
    inner: &'a mut W,
    state: ZipCryptoState,
    bytes_written: u64,
    scratch: Vec<u8>,
}

impl<'a, W: Write> StreamingZipCryptoWriter<'a, W> {
    fn new(inner: &'a mut W, password: &[u8], crc32: u32) -> io::Result<Self> {
        let mut this = Self {
            inner,
            state: ZipCryptoState::from_password(password),
            bytes_written: 0,
            scratch: Vec::with_capacity(64 * 1024),
        };
        // PKWARE APPNOTE 6.1.5: 11 cryptographically random bytes + high byte of plaintext CRC-32.
        let nonce = mizar_crypto::generate_nonce();
        let mut header = [0u8; 12];
        header[..11].copy_from_slice(&nonce[..11]);
        header[11] = (crc32 >> 24) as u8;
        this.write_all(&header)?;
        Ok(this)
    }

    fn bytes_written(&self) -> u64 {
        self.bytes_written
    }
}

impl<W: Write> Write for StreamingZipCryptoWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.scratch.clear();
        self.scratch.reserve(buf.len());
        for &b in buf {
            self.scratch.push(self.state.encrypt_byte(b));
        }
        self.inner.write_all(&self.scratch)?;
        self.bytes_written = self.bytes_written.saturating_add(buf.len() as u64);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct CentralDirRecord {
    name_bytes: Vec<u8>,
    flags: u16,
    method: u16,
    dos_time: u16,
    dos_date: u16,
    crc32: u32,
    compressed_size: u64,
    uncompressed_size: u64,
    local_header_offset: u64,
    version_needed: u16,
    unix_mode: u32,
}

fn read_retry_eintr<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match r.read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn stream_file_crc32_and_len(f: &mut File, buf: &mut [u8]) -> io::Result<(u32, u64)> {
    f.seek(SeekFrom::Start(0))?;
    let mut hasher = crc32fast::Hasher::new();
    let mut total = 0u64;
    loop {
        let n = read_retry_eintr(f, buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((hasher.finalize(), total))
}

pub(super) fn write_zip_streaming_zipcrypto(
    items: &[(PathBuf, String, u64)],
    tmp_path: &Path,
    total_raw: u64,
    password: &str,
    phase_name: &str,
    progress: Option<ProgressCallback<'_>>,
    mtime_fn: impl Fn(&Path) -> Option<zip::DateTime>,
) -> Result<(), MizarError> {
    let file_count = items.len();
    let mut done_bytes = 0u64;
    let pw_bytes = password.as_bytes();
    let mut out = BufWriter::with_capacity(2 * 1024 * 1024, File::create(tmp_path)?);
    let mut records: Vec<CentralDirRecord> = Vec::with_capacity(file_count);
    let mut copy_buf = vec![0u8; 128 * 1024];

    for (idx, (disk_path, arc_path, _est_sz)) in items.iter().enumerate() {
        let name_bytes = arc_path.as_bytes().to_vec();
        if name_bytes.len() > u16::MAX as usize {
            return Err(MizarError::InvalidInput(format!(
                "ZIP entry name exceeds 65535 bytes: {arc_path}"
            )));
        }

        // Pass 1: open once and compute streaming CRC-32 & exact byte length so the
        // ZipCrypto check byte is exact, handle stays pinned to the same inode, and RAM stays O(1).
        let mut src_f = File::open(disk_path)?;
        #[cfg(unix)]
        let unix_mode = {
            use std::os::unix::fs::PermissionsExt;
            let perm = src_f
                .metadata()
                .map(|m| m.permissions().mode() & 0o7777)
                .unwrap_or(0o644);
            0o100000u32 | perm
        };
        #[cfg(not(unix))]
        let unix_mode: u32 = 0o100644;
        let (crc32, actual_size) = stream_file_crc32_and_len(&mut src_f, &mut copy_buf)?;
        let method: u16 = if actual_size == 0 || is_incompressible_extension(arc_path) {
            0 // Stored
        } else {
            8 // Deflated
        };
        let dt = mtime_fn(disk_path).unwrap_or_default();
        let (dos_date, dos_time): (u16, u16) = dt.into();
        let flags: u16 = 0x0001 | if !arc_path.is_ascii() { 0x0800 } else { 0 };
        let local_header_offset = out.stream_position()?;
        let use_local_zip64 = actual_size >= ZIP64_PREEMPTIVE_THRESHOLD;
        let version_needed: u16 = if use_local_zip64 || local_header_offset >= ZIP64_LIMIT_U32 {
            45
        } else {
            20
        };

        // Write Local File Header (30 bytes + name + optional 20-byte ZIP64 extra)
        let local_extra_len: u16 = if use_local_zip64 { 20 } else { 0 };
        out.write_all(&0x0403_4B50u32.to_le_bytes())?;
        out.write_all(&version_needed.to_le_bytes())?;
        out.write_all(&flags.to_le_bytes())?;
        out.write_all(&method.to_le_bytes())?;
        out.write_all(&dos_time.to_le_bytes())?;
        out.write_all(&dos_date.to_le_bytes())?;
        out.write_all(&crc32.to_le_bytes())?;
        let hdr_comp_u32 = if use_local_zip64 { u32::MAX } else { 0 };
        let hdr_uncomp_u32 = if use_local_zip64 {
            u32::MAX
        } else {
            actual_size as u32
        };
        out.write_all(&hdr_comp_u32.to_le_bytes())?;
        out.write_all(&hdr_uncomp_u32.to_le_bytes())?;
        out.write_all(&(name_bytes.len() as u16).to_le_bytes())?;
        out.write_all(&local_extra_len.to_le_bytes())?;
        out.write_all(&name_bytes)?;
        let zip64_extra_pos = out.stream_position()?;
        if use_local_zip64 {
            out.write_all(&0x0001u16.to_le_bytes())?;
            out.write_all(&16u16.to_le_bytes())?;
            out.write_all(&actual_size.to_le_bytes())?;
            out.write_all(&0u64.to_le_bytes())?;
        }

        // Pass 2: rewind the same file handle and stream payload -> optional Deflate -> ZipCrypto,
        // verifying length and CRC-32 match Pass 1 so concurrent modification never yields a corrupt ZIP.
        let compressed_size = {
            src_f.seek(SeekFrom::Start(0))?;
            let mut crypto = StreamingZipCryptoWriter::new(&mut out, pw_bytes, crc32)?;
            let mut pass2_hasher = crc32fast::Hasher::new();
            let mut remaining = actual_size;
            if method == 0 {
                while remaining > 0 {
                    let want = (remaining as usize).min(copy_buf.len());
                    let n = read_retry_eintr(&mut src_f, &mut copy_buf[..want])?;
                    if n == 0 {
                        break;
                    }
                    pass2_hasher.update(&copy_buf[..n]);
                    crypto.write_all(&copy_buf[..n])?;
                    remaining -= n as u64;
                }
            } else {
                let mut deflater = DeflateEncoder::new(&mut crypto, Compression::default());
                while remaining > 0 {
                    let want = (remaining as usize).min(copy_buf.len());
                    let n = read_retry_eintr(&mut src_f, &mut copy_buf[..want])?;
                    if n == 0 {
                        break;
                    }
                    pass2_hasher.update(&copy_buf[..n]);
                    deflater.write_all(&copy_buf[..n])?;
                    remaining -= n as u64;
                }
                deflater.finish()?;
            }
            let mut trailing = [0u8; 1];
            let grew = read_retry_eintr(&mut src_f, &mut trailing)? > 0;
            if remaining != 0 || grew || pass2_hasher.finalize() != crc32 {
                return Err(MizarError::Io(io::Error::other(format!(
                    "source file changed while creating encrypted ZIP: {arc_path}"
                ))));
            }
            crypto.bytes_written()
        };

        let after_data_pos = out.stream_position()?;
        if use_local_zip64 {
            out.seek(SeekFrom::Start(zip64_extra_pos + 12))?;
            out.write_all(&compressed_size.to_le_bytes())?;
        } else {
            if compressed_size >= ZIP64_LIMIT_U32 {
                return Err(MizarError::InvalidInput(
                    "ZIP compressed entry exceeded 4 GiB without ZIP64 header".into(),
                ));
            }
            out.seek(SeekFrom::Start(local_header_offset + 18))?;
            out.write_all(&(compressed_size as u32).to_le_bytes())?;
        }
        out.seek(SeekFrom::Start(after_data_pos))?;

        records.push(CentralDirRecord {
            name_bytes,
            flags,
            method,
            dos_time,
            dos_date,
            crc32,
            compressed_size,
            uncompressed_size: actual_size,
            local_header_offset,
            version_needed,
            unix_mode,
        });

        done_bytes = done_bytes.saturating_add(actual_size);
        if let Some(cb) = progress {
            let frac = if total_raw > 0 {
                (done_bytes as f32 / total_raw as f32).min(0.99)
            } else {
                (idx + 1) as f32 / file_count.max(1) as f32
            };
            cb(ProgressEvent {
                phase: phase_name.to_string(),
                fraction: frac,
                done_bytes,
                total_bytes: total_raw,
                detail: arc_path.clone(),
            });
        }
    }

    // Write Central Directory
    let cd_offset = out.stream_position()?;
    for rec in &records {
        let need_uncomp64 = rec.uncompressed_size >= ZIP64_LIMIT_U32;
        let need_comp64 = rec.compressed_size >= ZIP64_LIMIT_U32;
        let need_off64 = rec.local_header_offset >= ZIP64_LIMIT_U32;
        let mut cd_extra = Vec::new();
        if need_uncomp64 || need_comp64 || need_off64 {
            let mut body = Vec::new();
            if need_uncomp64 {
                body.extend_from_slice(&rec.uncompressed_size.to_le_bytes());
            }
            if need_comp64 {
                body.extend_from_slice(&rec.compressed_size.to_le_bytes());
            }
            if need_off64 {
                body.extend_from_slice(&rec.local_header_offset.to_le_bytes());
            }
            cd_extra.extend_from_slice(&0x0001u16.to_le_bytes());
            cd_extra.extend_from_slice(&(body.len() as u16).to_le_bytes());
            cd_extra.extend_from_slice(&body);
        }
        let ver_needed = if !cd_extra.is_empty() {
            rec.version_needed.max(45)
        } else {
            rec.version_needed
        };
        // Version made by: Unix (3 << 8) | version_needed so permissions & standard tools align
        let ver_made_by: u16 = (3u16 << 8) | (ver_needed & 0x00FF);
        let ext_attrs: u32 = rec.unix_mode << 16;

        out.write_all(&0x0201_4B50u32.to_le_bytes())?;
        out.write_all(&ver_made_by.to_le_bytes())?;
        out.write_all(&ver_needed.to_le_bytes())?;
        out.write_all(&rec.flags.to_le_bytes())?;
        out.write_all(&rec.method.to_le_bytes())?;
        out.write_all(&rec.dos_time.to_le_bytes())?;
        out.write_all(&rec.dos_date.to_le_bytes())?;
        out.write_all(&rec.crc32.to_le_bytes())?;
        out.write_all(
            &(if need_comp64 {
                u32::MAX
            } else {
                rec.compressed_size as u32
            })
            .to_le_bytes(),
        )?;
        out.write_all(
            &(if need_uncomp64 {
                u32::MAX
            } else {
                rec.uncompressed_size as u32
            })
            .to_le_bytes(),
        )?;
        out.write_all(&(rec.name_bytes.len() as u16).to_le_bytes())?;
        out.write_all(&(cd_extra.len() as u16).to_le_bytes())?;
        out.write_all(&0u16.to_le_bytes())?; // comment len
        out.write_all(&0u16.to_le_bytes())?; // disk number start
        out.write_all(&0u16.to_le_bytes())?; // internal attrs
        out.write_all(&ext_attrs.to_le_bytes())?;
        out.write_all(
            &(if need_off64 {
                u32::MAX
            } else {
                rec.local_header_offset as u32
            })
            .to_le_bytes(),
        )?;
        out.write_all(&rec.name_bytes)?;
        out.write_all(&cd_extra)?;
    }

    let cd_end = out.stream_position()?;
    let cd_size = cd_end - cd_offset;
    let total_entries = records.len();

    let need_eocd64 = total_entries >= ZIP64_LIMIT_U16
        || cd_size >= ZIP64_LIMIT_U32
        || cd_offset >= ZIP64_LIMIT_U32;
    if need_eocd64 {
        let eocd64_offset = out.stream_position()?;
        // ZIP64 End of Central Directory Record
        out.write_all(&0x0606_4B50u32.to_le_bytes())?;
        out.write_all(&44u64.to_le_bytes())?;
        out.write_all(&((3u16 << 8) | 45u16).to_le_bytes())?;
        out.write_all(&45u16.to_le_bytes())?;
        out.write_all(&0u32.to_le_bytes())?;
        out.write_all(&0u32.to_le_bytes())?;
        out.write_all(&(total_entries as u64).to_le_bytes())?;
        out.write_all(&(total_entries as u64).to_le_bytes())?;
        out.write_all(&cd_size.to_le_bytes())?;
        out.write_all(&cd_offset.to_le_bytes())?;

        // ZIP64 End of Central Directory Locator
        out.write_all(&0x0706_4B50u32.to_le_bytes())?;
        out.write_all(&0u32.to_le_bytes())?;
        out.write_all(&eocd64_offset.to_le_bytes())?;
        out.write_all(&1u32.to_le_bytes())?;
    }

    // Standard End of Central Directory Record
    let eocd_entries = if total_entries >= ZIP64_LIMIT_U16 {
        u16::MAX
    } else {
        total_entries as u16
    };
    let eocd_cd_size = if cd_size >= ZIP64_LIMIT_U32 {
        u32::MAX
    } else {
        cd_size as u32
    };
    let eocd_cd_off = if cd_offset >= ZIP64_LIMIT_U32 {
        u32::MAX
    } else {
        cd_offset as u32
    };
    out.write_all(&0x0605_4B50u32.to_le_bytes())?;
    out.write_all(&0u16.to_le_bytes())?;
    out.write_all(&0u16.to_le_bytes())?;
    out.write_all(&eocd_entries.to_le_bytes())?;
    out.write_all(&eocd_entries.to_le_bytes())?;
    out.write_all(&eocd_cd_size.to_le_bytes())?;
    out.write_all(&eocd_cd_off.to_le_bytes())?;
    out.write_all(&0u16.to_le_bytes())?; // comment len

    out.flush()?;
    Ok(())
}
