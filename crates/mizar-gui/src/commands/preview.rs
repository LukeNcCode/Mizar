use std::path::{Path, PathBuf};

use base64::Engine as _;
use mizar_core::legacy::{read_legacy_file, read_legacy_file_prefix};
use mizar_core::MizarError;
use mizar_format::path_safety::normalize_archive_path;
use mizar_format::FormatError;
use tauri::State;

use crate::dto::{ImagePreviewDto, TextPreviewDto};
use crate::platform;
use crate::state::{create_private_dir_all, open_with_os_default, tr_ui, AppState, CmdError};

#[tauri::command]
pub async fn preview_text(
    state: State<'_, AppState>,
    archive_path: String,
    highlight_line: Option<usize>,
) -> Result<TextPreviewDto, CmdError> {
    const PREVIEW_MAX_BYTES: usize = 512 * 1024;
    let (arc_opt, leg_opt) = {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        (guard.archive.clone(), guard.legacy.clone())
    };
    let ap = archive_path.clone();
    let (bytes, total_size) = tauri::async_runtime::spawn_blocking(move || {
        if let Some(leg) = leg_opt {
            read_legacy_file_prefix(
                &leg.path,
                &ap,
                leg.password.as_deref().map(|s| s.as_str()),
                PREVIEW_MAX_BYTES,
            )
        } else if let Some(arc) = arc_opt {
            arc.read_file_prefix(&ap, PREVIEW_MAX_BYTES)
        } else {
            Err(MizarError::InvalidInput("当前未打开压缩包".to_string()))
        }
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    let truncated = total_size > bytes.len() as u64;
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();

    Ok(TextPreviewDto {
        path: archive_path,
        lines,
        total_size,
        truncated,
        highlight_line,
    })
}

#[tauri::command]
pub async fn preview_image(
    state: State<'_, AppState>,
    archive_path: String,
) -> Result<ImagePreviewDto, CmdError> {
    const MAX_IMG_BYTES: usize = 32 * 1024 * 1024;
    let (arc_opt, leg_opt) = {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        (guard.archive.clone(), guard.legacy.clone())
    };
    let ap = normalize_archive_path(&archive_path)
        .map_err(|e| CmdError::from_mizar(MizarError::Format(FormatError::from(e))))?;
    tauri::async_runtime::spawn_blocking(move || {
        // Pre-flight size check BEFORE decompressing/reading the image into RAM!
        if let Some(ref leg) = leg_opt {
            if let Some(ent) = leg.entries.iter().find(|e| e.path == ap) {
                if ent.size > MAX_IMG_BYTES as u64 {
                    return Err(CmdError::plain(
                        "图片超过 32 MiB 内存无痕看图上限，请双击调用本机看图软件或单独提取",
                    ));
                }
            }
        } else if let Some(ref arc) = arc_opt {
            if let Some(ent) = arc.files().iter().find(|e| e.path == ap) {
                if ent.size > MAX_IMG_BYTES as u64 {
                    return Err(CmdError::plain(
                        "图片超过 32 MiB 内存无痕看图上限，请双击调用本机看图软件或单独提取",
                    ));
                }
            }
        }

        let bytes = if let Some(leg) = leg_opt {
            read_legacy_file(&leg.path, &ap, leg.password.as_deref().map(|s| s.as_str()))
                .map_err(CmdError::from_mizar)?
        } else if let Some(arc) = arc_opt {
            arc.read_file(&ap).map_err(CmdError::from_mizar)?
        } else {
            return Err(CmdError::loc(
                "当前未打开压缩包",
                "目前未開啟壓縮包",
                "No archive is currently open",
                "アーカイブが開かれていません",
            ));
        };
        if bytes.len() > MAX_IMG_BYTES {
            return Err(CmdError::loc(
                "图片超过 32 MiB 内存预览上限，请双击调用本机看图软件或单独提取",
                "圖片超過 32 MiB 記憶體預覽上限，請雙擊使用預設程式開啟或單獨擷取",
                "Image exceeds 32 MiB in-memory preview limit; double-click to open with the default app or extract it",
                "画像が 32 MiB のメモリプレビュー上限を超えています。外部アプリで開くか展開してください",
            ));
        }
        // Header-only format & dimension verification (immune to multi-GB PNG/GIF pixel bombs!)
        let reader = image::ImageReader::new(std::io::Cursor::new(&bytes))
            .with_guessed_format()
            .map_err(|e| CmdError::plain(format!("{}: {e}", tr_ui("图片格式识别失败", "圖片格式識別失敗", "Failed to detect image format", "画像形式の判別に失敗"))))?;
        let guessed_fmt = reader.format().ok_or_else(|| {
            CmdError::loc(
                "不支持的图片格式或文件已损坏",
                "不支援的圖片格式或檔案已損壞",
                "Unsupported or corrupted image file",
                "未対応または破損した画像ファイルです",
            )
        })?;
        let (w, h) = reader
            .into_dimensions()
            .map_err(|e| CmdError::plain(format!("{}: {e}", tr_ui("图片头解析失败", "圖片標頭解析失敗", "Failed to read image dimensions", "画像サイズの解析に失敗"))))?;
        if w == 0 || h == 0 || (w as u64).saturating_mul(h as u64) > 64_000_000 {
            return Err(CmdError {
                code: "ZIP_BOMB",
                message: format!("abnormal image dimensions ({w}x{h}) blocked as potential pixel bomb"),
            });
        }

        let mime = match guessed_fmt {
            image::ImageFormat::Png => "image/png",
            image::ImageFormat::Jpeg => "image/jpeg",
            image::ImageFormat::WebP => "image/webp",
            image::ImageFormat::Gif => "image/gif",
            image::ImageFormat::Bmp => "image/bmp",
            image::ImageFormat::Ico => "image/x-icon",
            _ => {
                return Err(CmdError::loc(
                    "当前图片格式暂不支持内置预览，请双击用系统看图软件打开",
                    "目前圖片格式暫不支援內建預覽，請雙擊用系統檢視程式開啟",
                    "This image format is not supported by the built-in viewer; double-click to open externally",
                    "この画像形式は内蔵プレビュー非対応です。外部アプリで開いてください",
                ));
            }
        };
        let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
        Ok(ImagePreviewDto {
            path: ap,
            data_uri: format!("data:{mime};base64,{b64}"),
            width: w,
            height: h,
            file_bytes: bytes.len(),
        })
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
}

pub fn is_safe_native_open_ext(archive_path: &str) -> bool {
    let ext = Path::new(archive_path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        ext.as_str(),
        // Safe non-macro Office / WPS / OpenDocument & PDF documents
        "doc" | "docx" | "rtf" | "odt" | "wps"
            | "xls" | "xlsx" | "ods" | "et" | "csv"
            | "ppt" | "pptx" | "odp" | "dps"
            | "pdf" | "epub" | "djvu"
            // Raster images (excludes .svg which can execute scripts in browsers)
            | "png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "ico" | "tif" | "tiff"
            | "heic" | "heif" | "avif" | "psd" | "cr2" | "nef" | "arw"
            // Media
            | "mp3" | "wav" | "flac" | "aac" | "ogg" | "m4a" | "opus"
            | "mp4" | "mkv" | "mov" | "avi" | "webm" | "m4v"
            // Plain text / docs / config (excludes .html/.htm/.xml/.js/.vbs/.ps1/.bat/.cmd/.hta/.reg/.inf)
            | "txt" | "md" | "markdown" | "log" | "json" | "yaml" | "yml" | "toml"
            | "ini" | "cfg" | "conf" | "sql" | "css" | "rs" | "c" | "h" | "cpp" | "hpp"
            | "go" | "java" | "ts" | "tsx" | "jsx"
    )
}

pub fn is_windows_reserved_stem(stem: &str) -> bool {
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL"
            | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
            | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9"
    )
}

#[tauri::command]
pub async fn open_native(
    state: State<'_, AppState>,
    archive_path: String,
) -> Result<String, CmdError> {
    const MAX_NATIVE_OPEN_BYTES: u64 = 256 * 1024 * 1024;
    let ap = normalize_archive_path(&archive_path)
        .map_err(|e| CmdError::from_mizar(MizarError::Format(FormatError::from(e))))?;
    if !is_safe_native_open_ext(&ap) {
        return Err(CmdError {
            code: "SECURITY_BLOCK",
            message: format!("direct launch of '{ap}' is blocked (executable, script, macro document, or unverified type); extract manually first"),
        });
    }
    let (arc_opt, leg_opt, sandbox_root, seq) = {
        let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        guard.ephemeral_seq = guard.ephemeral_seq.wrapping_add(1);
        (
            guard.archive.clone(),
            guard.legacy.clone(),
            guard.ephemeral_root.clone(),
            guard.ephemeral_seq,
        )
    };

    let temp_file = tauri::async_runtime::spawn_blocking(move || {
        // Pre-flight size check before allocating RAM for ephemeral native launch
        if let Some(ref leg) = leg_opt {
            if let Some(ent) = leg.entries.iter().find(|e| e.path == ap) {
                if ent.size > MAX_NATIVE_OPEN_BYTES {
                    return Err(CmdError::loc(
                        "该文件超过 256 MiB 临时打开上限，请先提取到本地目录后再打开",
                        "該檔案超過 256 MiB 暫時開啟上限，請先擷取至本機資料夾後再開啟",
                        "File exceeds the 256 MiB ephemeral open limit; extract it locally first",
                        "ファイルが 256 MiB の一時展開上限を超えています。先に展開してから開いてください",
                    ));
                }
            }
        } else if let Some(ref arc) = arc_opt {
            if let Some(ent) = arc.files().iter().find(|e| e.path == ap) {
                if ent.size > MAX_NATIVE_OPEN_BYTES {
                    return Err(CmdError::loc(
                        "该文件超过 256 MiB 临时打开上限，请先提取到本地目录后再打开",
                        "該檔案超過 256 MiB 暫時開啟上限，請先擷取至本機資料夾後再開啟",
                        "File exceeds the 256 MiB ephemeral open limit; extract it locally first",
                        "ファイルが 256 MiB の一時展開上限を超えています。先に展開してから開いてください",
                    ));
                }
            }
        }

        let bytes = if let Some(leg) = leg_opt {
            read_legacy_file(&leg.path, &ap, leg.password.as_deref().map(|s| s.as_str()))
                .map_err(CmdError::from_mizar)?
        } else if let Some(arc) = arc_opt {
            arc.read_file(&ap).map_err(CmdError::from_mizar)?
        } else {
            return Err(CmdError::loc(
                "当前未打开压缩包",
                "目前未開啟壓縮包",
                "No archive is currently open",
                "アーカイブが開かれていません",
            ));
        };
        if (bytes.len() as u64) > MAX_NATIVE_OPEN_BYTES {
            return Err(CmdError::loc(
                "该文件超过 256 MiB 临时打开上限，请先提取到本地目录后再打开",
                "該檔案超過 256 MiB 暫時開啟上限，請先擷取至本機資料夾後再開啟",
                "File exceeds the 256 MiB ephemeral open limit; extract it locally first",
                "ファイルが 256 MiB の一時展開上限を超えています。先に展開してから開いてください",
            ));
        }
        write_and_launch_ephemeral(&sandbox_root, seq, &ap, &bytes).map_err(CmdError::plain)
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))??;

    let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
    guard.ephemeral_files.push(temp_file);
    Ok(archive_path)
}

fn write_and_launch_ephemeral(
    sandbox_root: &Path,
    seq: u64,
    archive_path: &str,
    bytes: &[u8],
) -> Result<PathBuf, String> {
    let raw_name = archive_path.rsplit('/').next().unwrap_or("preview_file");
    let safe_name: String = raw_name
        .chars()
        .map(|c| {
            if matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    let safe_name = safe_name.trim().trim_matches('.').to_string();
    let final_name = if safe_name.is_empty() {
        format!("file_{seq}.bin")
    } else {
        let stem = safe_name.split('.').next().unwrap_or(&safe_name);
        if is_windows_reserved_stem(stem) {
            format!("_{safe_name}")
        } else {
            safe_name
        }
    };
    create_private_dir_all(sandbox_root).map_err(|e| {
        format!(
            "{}{e}",
            tr_ui(
                "创建临时沙箱目录失败：",
                "建立暫時沙箱資料夾失敗：",
                "Failed to create temporary preview directory: ",
                "一時プレビューディレクトリの作成に失敗しました: ",
            )
        )
    })?;
    let slot_dir = sandbox_root.join(format!("{seq}"));
    create_private_dir_all(&slot_dir).map_err(|e| {
        format!(
            "{}{e}",
            tr_ui(
                "创建临时沙箱目录失败：",
                "建立暫時沙箱資料夾失敗：",
                "Failed to create temporary preview directory: ",
                "一時プレビューディレクトリの作成に失敗しました: ",
            )
        )
    })?;
    let temp_file = slot_dir.join(final_name);
    std::fs::write(&temp_file, bytes).map_err(|e| {
        format!(
            "{}{e}",
            tr_ui(
                "写入临时查看文件失败：",
                "寫入暫時檢視檔案失敗：",
                "Failed to write temporary preview file: ",
                "一時プレビューファイルの書き込みに失敗しました: ",
            )
        )
    })?;
    platform::apply_mark_of_the_web(&temp_file);
    open_with_os_default(&temp_file)?;
    Ok(temp_file)
}
