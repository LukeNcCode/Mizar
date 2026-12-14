use std::io;
use std::sync::Mutex;

use mizar_core::ArchiveReader;
use windows::Win32::System::Com::{
    IStream, STATFLAG_NONAME, STATSTG, STREAM_SEEK_END, STREAM_SEEK_SET,
};

/// Thread-safe wrapper around a Windows COM `IStream` for `MizarArchive::open_reader`.
///
/// SAFETY: `MizarArchive::open_reader`, `read_file`, and `search` ONLY invoke `read_exact_at`
/// on the caller's STA thread (never from Rayon worker threads), matching Windows `prevhost.exe`
/// Apartment threading requirements without copying huge archives to RAM or disk.
pub struct ComStreamReader {
    stream: Mutex<IStream>,
    len: u64,
}

unsafe impl Send for ComStreamReader {}
unsafe impl Sync for ComStreamReader {}

impl ComStreamReader {
    pub fn new(stream: IStream) -> Result<Self, String> {
        let mut stat = STATSTG::default();
        let len = unsafe {
            if stream.Stat(&mut stat, STATFLAG_NONAME).is_ok() && stat.cbSize > 0 {
                stat.cbSize
            } else {
                let mut end_pos: u64 = 0;
                stream
                    .Seek(0, STREAM_SEEK_END, Some(&mut end_pos))
                    .map_err(|e| format!("IStream::Seek(END) failed: {e}"))?;
                let _ = stream.Seek(0, STREAM_SEEK_SET, None);
                end_pos
            }
        };
        Ok(Self {
            stream: Mutex::new(stream),
            len,
        })
    }
}

impl ArchiveReader for ComStreamReader {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let seek_pos = i64::try_from(offset)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "stream offset exceeds i64::MAX"))?;
        let stream = self.stream.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            stream
                .Seek(seek_pos, STREAM_SEEK_SET, None)
                .map_err(|e| io::Error::other(format!("IStream::Seek failed: {e}")))?;

            let mut filled = 0usize;
            while filled < buf.len() {
                let remaining = (buf.len() - filled).min(u32::MAX as usize) as u32;
                let mut bytes_read: u32 = 0;
                let hr = stream.Read(
                    buf[filled..].as_mut_ptr() as *mut _,
                    remaining,
                    Some(&mut bytes_read),
                );
                if hr.is_err() {
                    return Err(io::Error::other(format!(
                        "IStream::Read failed: 0x{:08X}",
                        hr.0 as u32
                    )));
                }
                if bytes_read == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF reading COM IStream",
                    ));
                }
                filled += bytes_read as usize;
            }
        }
        Ok(())
    }
}
