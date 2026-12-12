use std::path::{Component, Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PathSafetyError {
    #[error("empty path is not allowed")]
    EmptyPath,
    #[error("absolute path or drive prefix is forbidden: {0}")]
    AbsoluteOrDrive(String),
    #[error("parent traversal ('..') or invalid segment is forbidden: {0}")]
    Traversal(String),
    #[error("illegal control character or NUL byte in path")]
    IllegalChar,
    #[error("Windows reserved device name in path segment: {0}")]
    WindowsReservedName(String),
    #[error("path segment ends with trailing dot or space (unsafe on Windows): {0}")]
    UnsafeTrailingChar(String),
    #[error("resolved destination escapes target directory: {0}")]
    EscapesDestination(String),
}

const WINDOWS_RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

fn is_windows_reserved(segment: &str) -> bool {
    let base = segment.split('.').next().unwrap_or(segment).trim_end();
    let upper = base.to_ascii_uppercase();
    WINDOWS_RESERVED.contains(&upper.as_str())
}

fn has_illegal_windows_char(segment: &str) -> bool {
    segment
        .bytes()
        .any(|b| matches!(b, b'<' | b'>' | b'"' | b'|' | b'?' | b'*'))
}

/// Validates and normalizes an archive-internal relative path to POSIX forward slashes (`/`).
/// Blocks Zip Slip traversal, drive letters, NUL bytes, illegal Windows chars, and reserved device names.
pub fn normalize_archive_path(raw: &str) -> Result<String, PathSafetyError> {
    if raw.is_empty() {
        return Err(PathSafetyError::EmptyPath);
    }
    if raw.bytes().any(|b| b == 0 || b < 0x20) {
        return Err(PathSafetyError::IllegalChar);
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(PathSafetyError::AbsoluteOrDrive(raw.to_string()));
    }
    // Check Windows drive prefix like "C:" or "c:/..."
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(PathSafetyError::AbsoluteOrDrive(raw.to_string()));
    }

    let unified = raw.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for seg in unified.split('/') {
        if seg.is_empty() || seg == "." {
            return Err(PathSafetyError::Traversal(raw.to_string()));
        }
        if seg == ".." {
            return Err(PathSafetyError::Traversal(raw.to_string()));
        }
        if seg.contains(':') {
            return Err(PathSafetyError::AbsoluteOrDrive(raw.to_string()));
        }
        if has_illegal_windows_char(seg) {
            return Err(PathSafetyError::IllegalChar);
        }
        if seg.ends_with(' ') || seg.ends_with('.') {
            return Err(PathSafetyError::UnsafeTrailingChar(seg.to_string()));
        }
        if is_windows_reserved(seg) {
            return Err(PathSafetyError::WindowsReservedName(seg.to_string()));
        }
        parts.push(seg);
    }

    if parts.is_empty() {
        return Err(PathSafetyError::EmptyPath);
    }

    Ok(parts.join("/"))
}

/// Verifies that no existing intermediate directory or target file beneath `dest_root`
/// is a symlink or NTFS junction/reparse point that could redirect writes outside `dest_root`.
pub fn verify_no_symlink_escape(dest_root: &Path, target_path: &Path) -> Result<(), PathSafetyError> {
    let rel = target_path
        .strip_prefix(dest_root)
        .map_err(|_| PathSafetyError::EscapesDestination(target_path.display().to_string()))?;
    let mut cur = dest_root.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                if let Ok(meta) = std::fs::symlink_metadata(&cur) {
                    if is_symlink_or_reparse(&meta) {
                        return Err(PathSafetyError::EscapesDestination(
                            cur.display().to_string(),
                        ));
                    }
                }
            }
            _ => {
                return Err(PathSafetyError::EscapesDestination(
                    target_path.display().to_string(),
                ));
            }
        }
    }
    Ok(())
}

fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

/// Safely joins an untrusted archive path onto `dest_root`, guaranteeing it cannot escape `dest_root`.
pub fn safe_join_extract_path(
    dest_root: &Path,
    archive_path: &str,
) -> Result<PathBuf, PathSafetyError> {
    let clean = normalize_archive_path(archive_path)?;
    let mut out = dest_root.to_path_buf();
    for seg in clean.split('/') {
        out.push(seg);
    }

    // Secondary structural verification via std::path::Component
    let rel = out
        .strip_prefix(dest_root)
        .map_err(|_| PathSafetyError::EscapesDestination(archive_path.to_string()))?;
    for comp in rel.components() {
        match comp {
            Component::Normal(_) => {}
            _ => return Err(PathSafetyError::EscapesDestination(archive_path.to_string())),
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_clean_relative_paths() {
        assert_eq!(normalize_archive_path("src/main.rs").unwrap(), "src/main.rs");
        assert_eq!(
            normalize_archive_path("中文目录\\报告 2026.txt").unwrap(),
            "中文目录/报告 2026.txt"
        );
    }

    #[test]
    fn blocks_zip_slip_and_unsafe_windows_names() {
        assert!(normalize_archive_path("../evil.txt").is_err());
        assert!(normalize_archive_path("a/../../evil.txt").is_err());
        assert!(normalize_archive_path("/etc/passwd").is_err());
        assert!(normalize_archive_path("C:\\Windows\\System32\\cmd.exe").is_err());
        assert!(normalize_archive_path("\\\\server\\share\\x").is_err());
        assert!(normalize_archive_path("dir/CON.txt").is_err());
        assert!(normalize_archive_path("dir/CON .txt").is_err());
        assert!(normalize_archive_path("dir/NUL").is_err());
        assert!(normalize_archive_path("dir/file.").is_err());
        assert!(normalize_archive_path("dir/bad\0name").is_err());
        assert!(normalize_archive_path("dir/bad<name>.txt").is_err());
        assert!(normalize_archive_path("dir/bad|name?.txt").is_err());
        assert!(normalize_archive_path("dir/bad*name\".txt").is_err());
    }
}
