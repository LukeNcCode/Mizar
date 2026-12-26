use std::path::Path;

use mizar_core::is_http_url;
use mizar_core::legacy::detect_legacy_format;
use serde::Serialize;

use crate::state::{
    detect_archive_encrypted, detect_source_format_code, is_mizar_file, strip_archive_stem,
};

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StartupPayload {
    None,
    Open { path: String },
    PackDialog { paths: Vec<String>, from_context_menu: bool },
    PackToDialog {
        paths: Vec<String>,
        default_dir: String,
        default_name: String,
    },
    ExtractToDialog {
        archive: String,
        default_dir: String,
        folder_name: String,
    },
    ConvertToDialog {
        archive: String,
        default_dir: String,
        default_name: String,
        source_format: String,
        source_encrypted: bool,
    },
    QuickPack { tier: String, target: String },
    QuickPackLegacy { format: String, target: String },
    QuickExtract {
        archive: String,
        to_subfolder: bool,
        extract_mode: String,
    },
    QuickConvert { tier: String, input: String },
}

pub fn parse_startup_payload() -> StartupPayload {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return StartupPayload::None;
    }
    match args[0].as_str() {
        "--quick-pack" if args.len() >= 3 => StartupPayload::QuickPack {
            tier: args[1].clone(),
            target: args[2].clone(),
        },
        "--quick-pack-legacy" if args.len() >= 3 => StartupPayload::QuickPackLegacy {
            format: args[1].clone(),
            target: args[2].clone(),
        },
        "--pack-dialog" if args.len() >= 2 => StartupPayload::PackDialog {
            paths: args[1..].to_vec(),
            from_context_menu: true,
        },
        "--pack-to" if args.len() >= 2 => {
            let paths = args[1..].to_vec();
            let first = Path::new(&paths[0]);
            let default_dir = first
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            let default_name = if first.is_dir() {
                first.file_name()
            } else {
                first.file_stem().or_else(|| first.file_name())
            }
            .and_then(|s| s.to_str())
            .unwrap_or("archive")
            .to_string();
            StartupPayload::PackToDialog {
                paths,
                default_dir,
                default_name,
            }
        }
        "--extract-to" if args.len() >= 2 => {
            let archive = args[1].clone();
            let arc_pb = Path::new(&archive);
            let default_dir = arc_pb
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            let folder_name = strip_archive_stem(arc_pb);
            StartupPayload::ExtractToDialog {
                archive,
                default_dir,
                folder_name,
            }
        }
        "--convert-to" if args.len() >= 2 => {
            let archive = args[1].clone();
            let arc_pb = Path::new(&archive);
            let default_dir = arc_pb
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            let default_name = strip_archive_stem(arc_pb);
            let source_format = detect_source_format_code(arc_pb);
            let source_encrypted = detect_archive_encrypted(arc_pb);
            StartupPayload::ConvertToDialog {
                archive,
                default_dir,
                default_name,
                source_format,
                source_encrypted,
            }
        }
        "--quick-extract-smart" if args.len() >= 2 => StartupPayload::QuickExtract {
            archive: args[1].clone(),
            to_subfolder: false,
            extract_mode: "smart".to_string(),
        },
        "--quick-extract-here" if args.len() >= 2 => StartupPayload::QuickExtract {
            archive: args[1].clone(),
            to_subfolder: false,
            extract_mode: "here".to_string(),
        },
        "--quick-extract-folder" if args.len() >= 2 => StartupPayload::QuickExtract {
            archive: args[1].clone(),
            to_subfolder: true,
            extract_mode: "subfolder".to_string(),
        },
        "--quick-convert" if args.len() >= 3 => StartupPayload::QuickConvert {
            tier: args[1].clone(),
            input: args[2].clone(),
        },
        "--open" if args.len() >= 2 => StartupPayload::Open {
            path: args[1].clone(),
        },
        "--" if args.len() >= 2 => {
            let rest = args[1..].to_vec();
            if rest.len() == 1 {
                let p = Path::new(&rest[0]);
                if is_http_url(&rest[0])
                    || (p.is_file() && (is_mizar_file(p) || detect_legacy_format(p).is_some()))
                {
                    return StartupPayload::Open { path: rest[0].clone() };
                }
            }
            StartupPayload::PackDialog {
                paths: rest,
                from_context_menu: false,
            }
        }
        flag if flag.starts_with('-') => {
            // Ignore unknown/truncated CLI flags or macOS LaunchServices `-psn_*` args instead of
            // treating them as filenames to pack!
            StartupPayload::None
        }
        _ => {
            let paths: Vec<String> = args
                .into_iter()
                .filter(|a| !a.starts_with("-psn_"))
                .collect();
            if paths.is_empty() {
                return StartupPayload::None;
            }
            if paths.len() == 1 {
                let p = Path::new(&paths[0]);
                if is_http_url(&paths[0])
                    || (p.is_file() && (is_mizar_file(p) || detect_legacy_format(p).is_some()))
                {
                    return StartupPayload::Open {
                        path: paths[0].clone(),
                    };
                }
            }
            // Dragging a folder, non-archive file, or multiple items onto the Mizar app/desktop icon
            // opens the Pack dialog pre-filled with all dragged paths!
            StartupPayload::PackDialog {
                paths,
                from_context_menu: false,
            }
        }
    }
}
