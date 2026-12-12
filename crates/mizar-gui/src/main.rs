#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, RichText};
use egui_extras::{Column, TableBuilder};
use mizar_core::legacy::{
    convert_legacy_to_mizar_with_progress, detect_legacy_format, extract_legacy_with_progress,
    list_legacy, read_legacy_file, read_legacy_file_prefix, LegacyFileEntry, LegacyFormat,
};
use mizar_core::{
    append_paths_with_progress, compact_archive_with_progress, pack_paths_with_progress,
    remove_paths_with_progress, AppendStats, CompactStats, DiffEntry, DiffKind, ExtractOptions,
    ExtractStats, MizarArchive, MizarError, PackOptions, PackStats, ProgressEvent, RemoveStats,
    SearchHit, SearchOptions, SearchReport, SnapshotSummary, VerifyReport,
};
use mizar_crypto::KdfPreset;
use mizar_format::{EncryptionMode, FileEntry, Tier};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone)]
enum StartupAction {
    None,
    Open(PathBuf),
    PackDialog(PathBuf),
    QuickPack { tier: Tier, target: PathBuf },
    QuickExtract { archive: PathBuf, to_subfolder: bool },
    QuickConvert { tier: Tier, input: PathBuf },
}

fn parse_startup_action() -> StartupAction {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return StartupAction::None;
    }
    match args[0].as_str() {
        "--quick-pack" if args.len() >= 3 => {
            let tier = args[1].parse::<Tier>().unwrap_or(Tier::Balanced);
            StartupAction::QuickPack {
                tier,
                target: PathBuf::from(&args[2]),
            }
        }
        "--pack-dialog" if args.len() >= 2 => StartupAction::PackDialog(PathBuf::from(&args[1])),
        "--quick-extract-here" if args.len() >= 2 => StartupAction::QuickExtract {
            archive: PathBuf::from(&args[1]),
            to_subfolder: false,
        },
        "--quick-extract-folder" if args.len() >= 2 => StartupAction::QuickExtract {
            archive: PathBuf::from(&args[1]),
            to_subfolder: true,
        },
        "--quick-convert" if args.len() >= 3 => {
            let tier = args[1].parse::<Tier>().unwrap_or(Tier::Balanced);
            StartupAction::QuickConvert {
                tier,
                input: PathBuf::from(&args[2]),
            }
        }
        other => StartupAction::Open(PathBuf::from(other)),
    }
}

const APP_ICON_PNG: &[u8] = include_bytes!("../../../assets/mizar-icon-128.png");

fn load_app_icon() -> Option<egui::IconData> {
    eframe::icon_data::from_png_bytes(APP_ICON_PNG).ok()
}

fn main() -> eframe::Result<()> {
    let action = parse_startup_action();
    let app_icon = load_app_icon();
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("Mizar 开阳星 — 极速安全可检索压缩软件")
        .with_inner_size([1060.0, 690.0])
        .with_min_inner_size([760.0, 480.0])
        .with_drag_and_drop(true);
    if let Some(ref icon) = app_icon {
        viewport = viewport.with_icon(Arc::new(icon.clone()));
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "Mizar",
        options,
        Box::new(move |cc| Ok(Box::new(MizarApp::new(cc, action, app_icon)))),
    )
}

#[derive(Clone)]
struct LegacyArchiveView {
    path: PathBuf,
    format: LegacyFormat,
    entries: Vec<LegacyFileEntry>,
    password: Option<Zeroizing<String>>,
}

enum BgResult {
    Progress(ProgressEvent),
    Opened {
        path: PathBuf,
        password: Option<Zeroizing<String>>,
        result: Result<Arc<MizarArchive>, String>,
        needs_password: bool,
    },
    LegacyOpened {
        path: PathBuf,
        result: Result<LegacyArchiveView, String>,
        needs_password: bool,
    },
    Packed(Result<PackStats, String>),
    Converted(Result<PackStats, String>),
    Appended(Result<AppendStats, String>),
    Removed(Result<RemoveStats, String>),
    Compacted(Result<CompactStats, String>),
    Extracted(Result<(ExtractStats, PathBuf), String>),
    SingleExtracted(Result<PathBuf, String>),
    Searched {
        query: String,
        result: Result<SearchReport, String>,
    },
    PreviewLoaded {
        path: String,
        highlight_line: Option<usize>,
        result: Result<String, String>,
    },
    Verified(Result<VerifyReport, String>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StatusKind {
    Normal,
    Success,
    Error,
}

struct PackModalState {
    open: bool,
    inputs: Vec<PathBuf>,
    output_path: String,
    tier: Tier,
    enable_encrypt: bool,
    stealth_mode: bool,
    kdf_high: bool,
    password: String,
    password_confirm: String,
    build_index: bool,
    last_created: Option<PathBuf>,
    error_msg: Option<String>,
}

impl Default for PackModalState {
    fn default() -> Self {
        Self {
            open: false,
            inputs: Vec::new(),
            output_path: String::new(),
            tier: Tier::Balanced,
            enable_encrypt: false,
            stealth_mode: true,
            kdf_high: false,
            password: String::new(),
            password_confirm: String::new(),
            build_index: true,
            last_created: None,
            error_msg: None,
        }
    }
}

struct PasswordModalState {
    open: bool,
    target_path: PathBuf,
    password: String,
    show_password: bool,
    error_msg: Option<String>,
}

impl Default for PasswordModalState {
    fn default() -> Self {
        Self {
            open: false,
            target_path: PathBuf::new(),
            password: String::new(),
            show_password: false,
            error_msg: None,
        }
    }
}

struct PreviewModalState {
    open: bool,
    archive_path: String,
    lines: Vec<String>,
    highlight_line: Option<usize>,
}

impl Default for PreviewModalState {
    fn default() -> Self {
        Self {
            open: false,
            archive_path: String::new(),
            lines: Vec::new(),
            highlight_line: None,
        }
    }
}

struct InfoModalState {
    open: bool,
}

#[derive(Default)]
struct HistoryModalState {
    open: bool,
    snapshots: Vec<SnapshotSummary>,
    active_version: usize,
    diff_from: usize,
    diff_to: usize,
    diffs: Vec<DiffEntry>,
    error_msg: Option<String>,
}

struct ActiveProgress {
    title: String,
    is_pack: bool,
    started_at: Instant,
    event: ProgressEvent,
}

struct MizarApp {
    dark_mode: bool,
    preview_pane_enabled: bool,
    logo_texture: Option<egui::TextureHandle>,
    archive_path: Option<PathBuf>,
    archive_password: Option<Zeroizing<String>>,
    /// Always points to the newest snapshot (tail footer) so History/Diff can switch freely between v1..=vN.
    latest_archive: Option<Arc<MizarArchive>>,
    /// Currently displayed archive snapshot (equals `latest_archive` unless viewing an older snapshot).
    archive: Option<Arc<MizarArchive>>,
    cached_raw_total: u64,
    legacy: Option<LegacyArchiveView>,
    pending_quick_extract: Option<(PathBuf, bool)>,
    cur_dir: String,
    selected: BTreeSet<String>,

    // Inline search bar (Bandizip-integrated)
    search_query: String,
    search_content: bool,
    search_regex: bool,
    search_icase: bool,
    last_executed_query: String,
    search_report: Option<SearchReport>,

    // Background worker channel
    tx: Sender<BgResult>,
    rx: Receiver<BgResult>,
    busy_label: Option<String>,
    active_progress: Option<ActiveProgress>,
    status_text: String,
    status_kind: StatusKind,
    pending_status: Option<(String, StatusKind)>,

    // Modals
    pack_modal: PackModalState,
    pw_modal: PasswordModalState,
    preview_modal: PreviewModalState,
    info_modal: InfoModalState,
    history_modal: HistoryModalState,
}

impl MizarApp {
    fn new(
        cc: &eframe::CreationContext<'_>,
        action: StartupAction,
        app_icon: Option<egui::IconData>,
    ) -> Self {
        setup_cjk_fonts(&cc.egui_ctx);
        apply_theme(&cc.egui_ctx, false);

        let logo_texture = app_icon.map(|ic| {
            let color_img = egui::ColorImage::from_rgba_unmultiplied(
                [ic.width as usize, ic.height as usize],
                &ic.rgba,
            );
            cc.egui_ctx
                .load_texture("mizar_logo", color_img, egui::TextureOptions::LINEAR)
        });

        let (tx, rx) = mpsc::channel();
        let preview_pane_enabled = is_preview_pane_registered();
        let mut app = Self {
            dark_mode: false,
            preview_pane_enabled,
            logo_texture,
            archive_path: None,
            archive_password: None,
            latest_archive: None,
            archive: None,
            cached_raw_total: 0,
            legacy: None,
            pending_quick_extract: None,
            cur_dir: String::new(),
            selected: BTreeSet::new(),
            search_query: String::new(),
            search_content: true,
            search_regex: false,
            search_icase: true,
            last_executed_query: String::new(),
            search_report: None,
            tx,
            rx,
            busy_label: None,
            active_progress: None,
            status_text: "就绪 · 支持 .mzf/.mzb/.mzx 及 .zip/.7z/.tar.gz（拖拽即可打开、转换或新建压缩）"
                .to_string(),
            status_kind: StatusKind::Normal,
            pending_status: None,
            pack_modal: PackModalState::default(),
            pw_modal: PasswordModalState::default(),
            preview_modal: PreviewModalState::default(),
            info_modal: InfoModalState { open: false },
            history_modal: HistoryModalState::default(),
        };

        let ctx = cc.egui_ctx.clone();
        match action {
            StartupAction::None => {}
            StartupAction::Open(p) if p.exists() => {
                app.spawn_open(ctx, p, None);
            }
            StartupAction::PackDialog(p) if p.exists() => {
                app.pack_modal.open = true;
                app.pack_modal.inputs.push(p);
                app.refresh_default_pack_output();
            }
            StartupAction::QuickPack { tier, target } if target.exists() => {
                app.spawn_quick_pack(ctx, tier, target);
            }
            StartupAction::QuickExtract {
                archive,
                to_subfolder,
            } if archive.exists() => {
                app.spawn_quick_extract(ctx, archive, to_subfolder, None);
            }
            StartupAction::QuickConvert { tier, input } if input.exists() => {
                app.spawn_convert_legacy(ctx, input, tier, None);
            }
            _ => {}
        }
        app
    }

    fn set_status(&mut self, msg: impl Into<String>, kind: StatusKind) {
        self.status_text = msg.into();
        self.status_kind = kind;
    }

    fn spawn_open(
        &mut self,
        ctx: egui::Context,
        path: PathBuf,
        password: Option<Zeroizing<String>>,
    ) {
        if let Some(fmt) = detect_legacy_format(&path) {
            self.busy_label = Some(format!("正在读取传统 {} 归档...", fmt.display_name()));
            let tx = self.tx.clone();
            thread::spawn(move || {
                let res = list_legacy(&path, password.as_deref().map(|s| s.as_str()));
                let (result, needs_password) = match res {
                    Ok(entries) => (
                        Ok(LegacyArchiveView {
                            path: path.clone(),
                            format: fmt,
                            entries,
                            password,
                        }),
                        false,
                    ),
                    Err(MizarError::PasswordRequired) => (
                        Err("此传统归档已加密，请输入密码打开".to_string()),
                        true,
                    ),
                    Err(e) => (Err(format!("打开失败：{e}")), false),
                };
                let _ = tx.send(BgResult::LegacyOpened {
                    path,
                    result,
                    needs_password,
                });
                ctx.request_repaint();
            });
            return;
        }

        self.busy_label = Some("正在打开并校验归档...".to_string());
        let tx = self.tx.clone();
        thread::spawn(move || {
            let res = MizarArchive::open(&path, password.as_deref().map(|s| s.as_str()));
            let msg = match res {
                Ok(arc) => BgResult::Opened {
                    path,
                    password,
                    result: Ok(Arc::new(arc)),
                    needs_password: false,
                },
                Err(MizarError::PasswordRequired) => BgResult::Opened {
                    path,
                    password: None,
                    result: Err("此归档已启用加密保护，请输入密码解锁".to_string()),
                    needs_password: true,
                },
                Err(MizarError::Crypto(e)) => BgResult::Opened {
                    path,
                    password: None,
                    result: Err(format!("密码错误或校验失败：{e}")),
                    needs_password: true,
                },
                Err(e) => BgResult::Opened {
                    path,
                    password: None,
                    result: Err(format!("打开失败：{e}")),
                    needs_password: false,
                },
            };
            let _ = tx.send(msg);
            ctx.request_repaint();
        });
    }

    fn spawn_quick_pack(&mut self, ctx: egui::Context, tier: Tier, target: PathBuf) {
        let stem = target
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("archive");
        let parent = target.parent().unwrap_or_else(|| Path::new("."));
        let output = unique_output_path(&parent.join(format!("{stem}.{}", tier.extension())));
        let opts = PackOptions {
            tier,
            build_index: true,
            ..Default::default()
        };
        let title = format!("右键快捷压缩 — {}", tier.display_name());
        self.busy_label = Some(format!("{title}..."));
        self.active_progress = Some(ActiveProgress {
            title,
            is_pack: false, // Show centered progress modal since pack modal isn't open
            started_at: Instant::now(),
            event: ProgressEvent {
                phase: "扫描文件".to_string(),
                fraction: 0.0,
                done_bytes: 0,
                total_bytes: 0,
                detail: target.display().to_string(),
            },
        });
        let tx = self.tx.clone();
        thread::spawn(move || {
            let tx_p = tx.clone();
            let ctx_p = ctx.clone();
            let on_prog = move |ev: ProgressEvent| {
                let _ = tx_p.send(BgResult::Progress(ev));
                ctx_p.request_repaint();
            };
            let res = pack_paths_with_progress(&[target], &output, &opts, Some(&on_prog))
                .map_err(|e| e.to_string());
            let _ = tx.send(BgResult::Packed(res));
            ctx.request_repaint();
        });
    }

    fn spawn_quick_extract(
        &mut self,
        ctx: egui::Context,
        archive_path: PathBuf,
        to_subfolder: bool,
        password: Option<Zeroizing<String>>,
    ) {
        let parent = archive_path.parent().unwrap_or_else(|| Path::new("."));
        let dest = if to_subfolder {
            let stem = strip_archive_stem(&archive_path);
            parent.join(stem)
        } else {
            parent.to_path_buf()
        };
        self.archive_path = Some(archive_path.clone());
        self.pending_quick_extract = Some((archive_path.clone(), to_subfolder));
        let title = format!(
            "右键快捷解压 — {}",
            archive_path.file_name().and_then(|n| n.to_str()).unwrap_or("")
        );
        self.busy_label = Some(format!("{title}..."));
        self.active_progress = Some(ActiveProgress {
            title,
            is_pack: false,
            started_at: Instant::now(),
            event: ProgressEvent {
                phase: "准备解压".to_string(),
                fraction: 0.0,
                done_bytes: 0,
                total_bytes: 0,
                detail: dest.display().to_string(),
            },
        });
        let tx = self.tx.clone();
        thread::spawn(move || {
            let opts = ExtractOptions {
                overwrite: true,
                ..Default::default()
            };
            let tx_p = tx.clone();
            let ctx_p = ctx.clone();
            let on_prog = move |ev: ProgressEvent| {
                let _ = tx_p.send(BgResult::Progress(ev));
                ctx_p.request_repaint();
            };
            let pw_str = password.as_deref().map(|s| s.as_str());
            let res = if detect_legacy_format(&archive_path).is_some() {
                extract_legacy_with_progress(&archive_path, &dest, &opts, pw_str, Some(&on_prog))
            } else {
                MizarArchive::open(&archive_path, pw_str)
                    .and_then(|arc| arc.extract_all_with_progress(&dest, &opts, Some(&on_prog)))
            };
            let _ = tx.send(BgResult::Extracted(
                res.map(|s| (s, dest)).map_err(|e| e.to_string()),
            ));
            ctx.request_repaint();
        });
    }

    fn spawn_convert_legacy(
        &mut self,
        ctx: egui::Context,
        input: PathBuf,
        tier: Tier,
        input_password: Option<Zeroizing<String>>,
    ) {
        let stem = strip_archive_stem(&input);
        let parent = input.parent().unwrap_or_else(|| Path::new("."));
        let output = unique_output_path(&parent.join(format!("{stem}.{}", tier.extension())));
        let opts = PackOptions {
            tier,
            build_index: true,
            ..Default::default()
        };
        let title = format!("流式转换为 {}", tier.display_name());
        self.busy_label = Some(format!("{title}..."));
        self.active_progress = Some(ActiveProgress {
            title,
            is_pack: false,
            started_at: Instant::now(),
            event: ProgressEvent {
                phase: "零落盘流式转换".to_string(),
                fraction: 0.0,
                done_bytes: 0,
                total_bytes: 0,
                detail: input.display().to_string(),
            },
        });
        let tx = self.tx.clone();
        thread::spawn(move || {
            let tx_p = tx.clone();
            let ctx_p = ctx.clone();
            let on_prog = move |ev: ProgressEvent| {
                let _ = tx_p.send(BgResult::Progress(ev));
                ctx_p.request_repaint();
            };
            let res = convert_legacy_to_mizar_with_progress(
                &input,
                &output,
                input_password.as_deref().map(|s| s.as_str()),
                &opts,
                Some(&on_prog),
            )
            .map_err(|e| e.to_string());
            let _ = tx.send(BgResult::Converted(res));
            ctx.request_repaint();
        });
    }

    fn spawn_append(&mut self, ctx: egui::Context) {
        let Some(arc_path) = self.archive_path.clone() else {
            return;
        };
        let Some(files) = rfd::FileDialog::new()
            .set_title("选择要增量追加到归档的新增/更新文件")
            .pick_files()
        else {
            return;
        };
        if files.is_empty() {
            return;
        }
        let pw = self.archive_password.clone();
        let title = "尾部增量追加新快照".to_string();
        self.busy_label = Some(format!("{title}..."));
        self.active_progress = Some(ActiveProgress {
            title,
            is_pack: false,
            started_at: Instant::now(),
            event: ProgressEvent {
                phase: "比对增量文件".to_string(),
                fraction: 0.0,
                done_bytes: 0,
                total_bytes: 0,
                detail: format!("共 {} 项待追加", files.len()),
            },
        });
        let tx = self.tx.clone();
        thread::spawn(move || {
            let tx_p = tx.clone();
            let ctx_p = ctx.clone();
            let on_prog = move |ev: ProgressEvent| {
                let _ = tx_p.send(BgResult::Progress(ev));
                ctx_p.request_repaint();
            };
            let res = append_paths_with_progress(
                &arc_path,
                &files,
                pw.as_deref().map(|s| s.as_str()),
                Some(&on_prog),
            )
            .map_err(|e| e.to_string());
            let _ = tx.send(BgResult::Appended(res));
            ctx.request_repaint();
        });
    }

    fn spawn_remove_selected(&mut self, ctx: egui::Context) {
        let Some(arc_path) = self.archive_path.clone() else {
            return;
        };
        if self.selected.is_empty() {
            return;
        }
        let targets: Vec<String> = self.selected.iter().cloned().collect();
        let pw = self.archive_password.clone();
        let title = "尾部增量移除所选条目".to_string();
        self.busy_label = Some(format!("{title}..."));
        self.active_progress = Some(ActiveProgress {
            title,
            is_pack: false,
            started_at: Instant::now(),
            event: ProgressEvent {
                phase: "匹配待移除条目".to_string(),
                fraction: 0.0,
                done_bytes: 0,
                total_bytes: 0,
                detail: format!("共选中 {} 项（零重压提交新快照）", targets.len()),
            },
        });
        let tx = self.tx.clone();
        thread::spawn(move || {
            let tx_p = tx.clone();
            let ctx_p = ctx.clone();
            let on_prog = move |ev: ProgressEvent| {
                let _ = tx_p.send(BgResult::Progress(ev));
                ctx_p.request_repaint();
            };
            let res = remove_paths_with_progress(
                &arc_path,
                &targets,
                pw.as_deref().map(|s| s.as_str()),
                Some(&on_prog),
            )
            .map_err(|e| e.to_string());
            let _ = tx.send(BgResult::Removed(res));
            ctx.request_repaint();
        });
    }

    fn spawn_compact(&mut self, ctx: egui::Context) {
        let Some(arc_path) = self.archive_path.clone() else {
            return;
        };
        // Release open FileArchiveReader handles in the UI before atomic MoveFileExW replacement on Windows.
        self.archive = None;
        self.latest_archive = None;
        self.history_modal.open = false;
        self.selected.clear();
        self.search_report = None;

        let pw = self.archive_password.clone();
        let title = "整理瘦身并回收空间".to_string();
        self.busy_label = Some(format!("{title}..."));
        self.active_progress = Some(ActiveProgress {
            title,
            is_pack: false,
            started_at: Instant::now(),
            event: ProgressEvent {
                phase: "分析活跃数据块".to_string(),
                fraction: 0.0,
                done_bytes: 0,
                total_bytes: 0,
                detail: arc_path.display().to_string(),
            },
        });
        let tx = self.tx.clone();
        thread::spawn(move || {
            let tx_p = tx.clone();
            let ctx_p = ctx.clone();
            let on_prog = move |ev: ProgressEvent| {
                let _ = tx_p.send(BgResult::Progress(ev));
                ctx_p.request_repaint();
            };
            let res = compact_archive_with_progress(
                &arc_path,
                pw.as_deref().map(|s| s.as_str()),
                Some(&on_prog),
            )
            .map_err(|e| e.to_string());
            let _ = tx.send(BgResult::Compacted(res));
            ctx.request_repaint();
        });
    }

    fn open_history_modal(&mut self) {
        let Some(ref arc) = self.latest_archive else {
            return;
        };
        match arc.list_snapshots() {
            Ok(snaps) => {
                let n = snaps.len();
                let to_v = n;
                let from_v = n.saturating_sub(1).max(1);
                let diffs = if n >= 2 {
                    arc.diff_snapshots(from_v, to_v).unwrap_or_default()
                } else {
                    Vec::new()
                };
                let cur_ver = if self.history_modal.active_version >= 1
                    && self.history_modal.active_version <= n
                {
                    self.history_modal.active_version
                } else {
                    n
                };
                self.history_modal = HistoryModalState {
                    open: true,
                    snapshots: snaps,
                    active_version: cur_ver,
                    diff_from: from_v,
                    diff_to: to_v,
                    diffs,
                    error_msg: None,
                };
            }
            Err(e) => {
                self.set_status(format!("读取历史快照失败：{e}"), StatusKind::Error);
            }
        }
    }

    fn spawn_search(&mut self, ctx: egui::Context) {
        let Some(arc) = self.archive.clone() else {
            return;
        };
        let q = self.search_query.trim().to_string();
        if q.is_empty() {
            self.search_report = None;
            self.last_executed_query.clear();
            return;
        }
        if !self.search_content {
            self.search_report = None;
            self.last_executed_query = q;
            return;
        }
        self.busy_label = Some("免解压检索中...".to_string());
        self.last_executed_query = q.clone();
        let opts = SearchOptions {
            regex: self.search_regex,
            case_insensitive: self.search_icase,
            max_matches: Some(2000),
        };
        let tx = self.tx.clone();
        thread::spawn(move || {
            let res = arc.search(&q, &opts).map_err(|e| e.to_string());
            let _ = tx.send(BgResult::Searched {
                query: q,
                result: res,
            });
            ctx.request_repaint();
        });
    }

    fn spawn_preview(
        &mut self,
        ctx: egui::Context,
        archive_path: String,
        highlight_line: Option<usize>,
    ) {
        const PREVIEW_MAX_BYTES: usize = 512 * 1024;
        if let Some(leg) = self.legacy.clone() {
            self.busy_label = Some(format!("正在内存读取 {archive_path}..."));
            let tx = self.tx.clone();
            thread::spawn(move || {
                let res = read_legacy_file_prefix(
                    &leg.path,
                    &archive_path,
                    leg.password.as_deref().map(|s| s.as_str()),
                    PREVIEW_MAX_BYTES,
                )
                .map(|(bytes, total_sz)| {
                    let mut text = String::from_utf8_lossy(&bytes).into_owned();
                    if total_sz > bytes.len() as u64 {
                        text.push_str(&format!(
                            "\n\n... [文件较大，仅按需读取前 512 KiB，完整大小 {}]",
                            format_bytes(total_sz)
                        ));
                    }
                    text
                });
                let _ = tx.send(BgResult::PreviewLoaded {
                    path: archive_path,
                    highlight_line,
                    result: res.map_err(|e| e.to_string()),
                });
                ctx.request_repaint();
            });
            return;
        }
        let Some(arc) = self.archive.clone() else {
            return;
        };
        self.busy_label = Some(format!("正在内存无痕读取 {archive_path}..."));
        let tx = self.tx.clone();
        thread::spawn(move || {
            let res = arc
                .read_file_prefix(&archive_path, PREVIEW_MAX_BYTES)
                .map(|(bytes, total_sz)| {
                    let mut text = String::from_utf8_lossy(&bytes).into_owned();
                    if total_sz > bytes.len() as u64 {
                        text.push_str(&format!(
                            "\n\n... [文件较大，仅按需解密前 512 KiB，点击右上角“单独提取”可导出完整 {}]",
                            format_bytes(total_sz)
                        ));
                    }
                    text
                });
            let _ = tx.send(BgResult::PreviewLoaded {
                path: archive_path,
                highlight_line,
                result: res.map_err(|e| e.to_string()),
            });
            ctx.request_repaint();
        });
    }

    fn spawn_extract_single(&mut self, ctx: egui::Context, archive_path: String) {
        let default_name = Path::new(&archive_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("extracted_file");
        let Some(save_to) = rfd::FileDialog::new()
            .set_title("单独提取文件到...")
            .set_file_name(default_name)
            .save_file()
        else {
            return;
        };
        if let Some(leg) = self.legacy.clone() {
            self.busy_label = Some(format!("正在提取 {archive_path}..."));
            let tx = self.tx.clone();
            thread::spawn(move || {
                let res = read_legacy_file(
                    &leg.path,
                    &archive_path,
                    leg.password.as_deref().map(|s| s.as_str()),
                )
                .map_err(|e| e.to_string())
                .and_then(|data| {
                    std::fs::write(&save_to, data).map_err(|e| e.to_string())?;
                    Ok(save_to)
                });
                let _ = tx.send(BgResult::SingleExtracted(res));
                ctx.request_repaint();
            });
            return;
        }
        let Some(arc) = self.archive.clone() else {
            return;
        };
        self.busy_label = Some(format!("正在秒抽 {archive_path}..."));
        let tx = self.tx.clone();
        thread::spawn(move || {
            let res = arc
                .read_file(&archive_path)
                .map_err(|e| e.to_string())
                .and_then(|data| {
                    std::fs::write(&save_to, data).map_err(|e| e.to_string())?;
                    Ok(save_to)
                });
            let _ = tx.send(BgResult::SingleExtracted(res));
            ctx.request_repaint();
        });
    }

    fn spawn_extract(&mut self, ctx: egui::Context) {
        if let Some(leg) = self.legacy.clone() {
            let Some(dest) = rfd::FileDialog::new()
                .set_title("选择安全解压目标文件夹")
                .pick_folder()
            else {
                return;
            };
            let title = format!("正在安全解压 {} 归档", leg.format.display_name());
            self.busy_label = Some(format!("{title}..."));
            self.active_progress = Some(ActiveProgress {
                title,
                is_pack: false,
                started_at: Instant::now(),
                event: ProgressEvent {
                    phase: "安全解压".to_string(),
                    fraction: 0.0,
                    done_bytes: 0,
                    total_bytes: 0,
                    detail: leg.path.display().to_string(),
                },
            });
            let tx = self.tx.clone();
            thread::spawn(move || {
                let opts = ExtractOptions {
                    overwrite: true,
                    ..Default::default()
                };
                let tx_p = tx.clone();
                let ctx_p = ctx.clone();
                let on_prog = move |ev: ProgressEvent| {
                    let _ = tx_p.send(BgResult::Progress(ev));
                    ctx_p.request_repaint();
                };
                let res = extract_legacy_with_progress(
                    &leg.path,
                    &dest,
                    &opts,
                    leg.password.as_deref().map(|s| s.as_str()),
                    Some(&on_prog),
                );
                let _ = tx.send(BgResult::Extracted(
                    res.map(|s| (s, dest)).map_err(|e| e.to_string()),
                ));
                ctx.request_repaint();
            });
            return;
        }
        let Some(arc) = self.archive.clone() else {
            return;
        };
        let Some(dest) = rfd::FileDialog::new()
            .set_title("选择解压目标文件夹")
            .pick_folder()
        else {
            return;
        };
        let selected: Vec<String> = self.selected.iter().cloned().collect();
        let title = if selected.is_empty() {
            "正在全核极速解压全部文件".to_string()
        } else {
            format!("正在提取已勾选的 {} 项", selected.len())
        };
        self.busy_label = Some(format!("{title}..."));
        self.active_progress = Some(ActiveProgress {
            title,
            is_pack: false,
            started_at: Instant::now(),
            event: ProgressEvent {
                phase: "准备解压".to_string(),
                fraction: 0.0,
                done_bytes: 0,
                total_bytes: 0,
                detail: "正在校验归档路径与安全防线...".to_string(),
            },
        });
        let tx = self.tx.clone();
        thread::spawn(move || {
            let opts = ExtractOptions {
                overwrite: true,
                ..Default::default()
            };
            let tx_p = tx.clone();
            let ctx_p = ctx.clone();
            let on_prog = move |ev: ProgressEvent| {
                let _ = tx_p.send(BgResult::Progress(ev));
                ctx_p.request_repaint();
            };
            let res = if selected.is_empty() {
                arc.extract_all_with_progress(&dest, &opts, Some(&on_prog))
            } else {
                arc.extract_selected_with_progress(&selected, &dest, &opts, Some(&on_prog))
            };
            let _ = tx.send(BgResult::Extracted(
                res.map(|s| (s, dest)).map_err(|e| e.to_string()),
            ));
            ctx.request_repaint();
        });
    }

    fn spawn_verify(&mut self, ctx: egui::Context) {
        let Some(arc) = self.archive.clone() else {
            return;
        };
        self.busy_label = Some("正在逐块验证 BLAKE3 与 AEAD 完整性...".to_string());
        let tx = self.tx.clone();
        thread::spawn(move || {
            let res = arc.verify().map_err(|e| e.to_string());
            let _ = tx.send(BgResult::Verified(res));
            ctx.request_repaint();
        });
    }

    fn spawn_pack(&mut self, ctx: egui::Context) {
        if self.pack_modal.inputs.is_empty() {
            self.pack_modal.error_msg = Some("请先添加至少一个文件或文件夹".to_string());
            return;
        }
        if self.pack_modal.output_path.trim().is_empty() {
            self.pack_modal.error_msg = Some("请指定输出压缩包路径".to_string());
            return;
        }
        let encryption = if self.pack_modal.enable_encrypt {
            if self.pack_modal.password.is_empty() {
                self.pack_modal.error_msg = Some("启用加密时密码不能为空".to_string());
                return;
            }
            if self.pack_modal.password != self.pack_modal.password_confirm {
                self.pack_modal.error_msg = Some("两次输入的密码不一致".to_string());
                return;
            }
            if self.pack_modal.stealth_mode {
                EncryptionMode::FullStealth
            } else {
                EncryptionMode::ContentOnly
            }
        } else {
            EncryptionMode::None
        };

        self.pack_modal.error_msg = None;
        self.pack_modal.last_created = None;
        let inputs = self.pack_modal.inputs.clone();
        let output = PathBuf::from(self.pack_modal.output_path.trim());
        let opts = PackOptions {
            tier: self.pack_modal.tier,
            encryption,
            password: if encryption.is_encrypted() {
                Some(Zeroizing::new(self.pack_modal.password.clone()))
            } else {
                None
            },
            kdf_preset: if self.pack_modal.kdf_high {
                KdfPreset::High
            } else {
                KdfPreset::Standard
            },
            build_index: self.pack_modal.build_index,
            ..Default::default()
        };

        let title = format!("正在压缩打包 — {}", opts.tier.display_name());
        self.busy_label = Some(format!("{title}..."));
        self.active_progress = Some(ActiveProgress {
            title,
            is_pack: true,
            started_at: Instant::now(),
            event: ProgressEvent {
                phase: "扫描文件".to_string(),
                fraction: 0.0,
                done_bytes: 0,
                total_bytes: 0,
                detail: "正在扫描待压缩文件...".to_string(),
            },
        });
        let tx = self.tx.clone();
        thread::spawn(move || {
            let tx_p = tx.clone();
            let ctx_p = ctx.clone();
            let on_prog = move |ev: ProgressEvent| {
                let _ = tx_p.send(BgResult::Progress(ev));
                ctx_p.request_repaint();
            };
            let res = pack_paths_with_progress(&inputs, &output, &opts, Some(&on_prog))
                .map_err(|e| e.to_string());
            let _ = tx.send(BgResult::Packed(res));
            ctx.request_repaint();
        });
    }

    fn poll_bg(&mut self, ctx: &egui::Context) {
        while let Ok(msg) = self.rx.try_recv() {
            if let BgResult::Progress(ev) = msg {
                if let Some(ref mut ap) = self.active_progress {
                    ap.event = ev;
                }
                continue;
            }
            self.busy_label = None;
            self.active_progress = None;
            match msg {
                BgResult::Progress(_) => unreachable!(),
                BgResult::Opened {
                    path,
                    password,
                    result,
                    needs_password,
                } => match result {
                    Ok(arc) => {
                        let name = path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("archive")
                            .to_string();
                        let fcount = arc.files().len();
                        let tier_name = arc.header().tier.display_name();
                        let snap_cnt = arc.list_snapshots().map(|s| s.len()).unwrap_or(1);
                        let raw_total: u64 = arc.files().iter().map(|f| f.size).sum();
                        self.latest_archive = Some(arc.clone());
                        self.archive = Some(arc);
                        self.cached_raw_total = raw_total;
                        self.legacy = None;
                        self.archive_path = Some(path);
                        self.archive_password = password;
                        self.pending_quick_extract = None;
                        self.history_modal.active_version = snap_cnt;
                        self.cur_dir.clear();
                        self.selected.clear();
                        self.search_query.clear();
                        self.search_report = None;
                        self.pw_modal.open = false;
                        self.pw_modal.password.zeroize();
                        self.pw_modal.error_msg = None;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Title(format!(
                            "{name} — Mizar 开阳星"
                        )));
                        let snap_tag = if snap_cnt > 1 {
                            format!(" · {snap_cnt} 个历史快照")
                        } else {
                            String::new()
                        };
                        if let Some((msg, kind)) = self.pending_status.take() {
                            self.set_status(msg, kind);
                        } else {
                            self.set_status(
                                format!("已打开 {name}（{fcount} 个文件 · {tier_name}{snap_tag}）"),
                                StatusKind::Success,
                            );
                        }
                    }
                    Err(e) => {
                        if needs_password {
                            self.pw_modal.open = true;
                            self.pw_modal.target_path = path;
                            self.pw_modal.error_msg = Some(e.clone());
                        }
                        self.set_status(e, StatusKind::Error);
                    }
                },
                BgResult::LegacyOpened {
                    path,
                    result,
                    needs_password,
                } => match result {
                    Ok(view) => {
                        let name = path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("archive")
                            .to_string();
                        let fcount = view.entries.len();
                        let fmt_name = view.format.display_name();
                        self.latest_archive = None;
                        self.archive = None;
                        self.cached_raw_total = 0;
                        self.archive_password = None;
                        self.legacy = Some(view);
                        self.archive_path = Some(path);
                        self.pending_quick_extract = None;
                        self.cur_dir.clear();
                        self.selected.clear();
                        self.search_query.clear();
                        self.search_content = false;
                        self.search_report = None;
                        self.pw_modal.open = false;
                        self.pw_modal.password.zeroize();
                        self.pw_modal.error_msg = None;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Title(format!(
                            "{name} [{fmt_name}] — Mizar 开阳星"
                        )));
                        self.set_status(
                            format!("已打开传统 {fmt_name} 归档 {name}（{fcount} 个文件）· 可安全解压或一键转为 Mizar 格式开启全文秒搜"),
                            StatusKind::Success,
                        );
                    }
                    Err(e) => {
                        if needs_password {
                            self.pw_modal.open = true;
                            self.pw_modal.target_path = path;
                            self.pw_modal.error_msg = Some(e.clone());
                        }
                        self.set_status(e, StatusKind::Error);
                    }
                },
                BgResult::Converted(res) => match res {
                    Ok(stats) => {
                        let ratio = if stats.raw_bytes > 0 {
                            (stats.archive_bytes as f64 / stats.raw_bytes as f64) * 100.0
                        } else {
                            100.0
                        };
                        let out = stats.output_path.clone();
                        let msg = format!(
                            "零落盘转换成功：{}（{} → {}，{:.1}% · 耗时 {} ms）",
                            out.display(),
                            format_bytes(stats.raw_bytes),
                            format_bytes(stats.archive_bytes),
                            ratio,
                            stats.elapsed_ms
                        );
                        self.set_status(msg.clone(), StatusKind::Success);
                        self.pending_status = Some((msg, StatusKind::Success));
                        self.spawn_open(ctx.clone(), out, None);
                    }
                    Err(e) => self.set_status(format!("转换失败：{e}"), StatusKind::Error),
                },
                BgResult::Appended(res) => match res {
                    Ok(stats) => {
                        let p = stats.archive_path.clone();
                        let pw = self.archive_password.clone();
                        let msg = format!(
                            "增量快照 v{} 提交成功（新增 {} / 修改 {} / 未变免重压 {} · 仅追加 {} · {} ms）",
                            stats.new_version,
                            stats.files_added,
                            stats.files_modified,
                            stats.files_unchanged,
                            format_bytes(stats.bytes_appended),
                            stats.elapsed_ms
                        );
                        self.set_status(msg.clone(), StatusKind::Success);
                        self.pending_status = Some((msg, StatusKind::Success));
                        self.spawn_open(ctx.clone(), p, pw);
                    }
                    Err(e) => {
                        if e.contains("password required") {
                            if let Some(p) = self.archive_path.clone() {
                                self.pw_modal.open = true;
                                self.pw_modal.target_path = p;
                                self.pw_modal.error_msg =
                                    Some("此归档已加密，请先输入密码解锁后再增量追加".to_string());
                            }
                        }
                        self.set_status(format!("增量追加失败：{e}"), StatusKind::Error);
                    }
                },
                BgResult::Removed(res) => match res {
                    Ok(stats) => {
                        let p = stats.archive_path.clone();
                        let pw = self.archive_password.clone();
                        self.selected.clear();
                        let msg = format!(
                            "增量移除成功（快照 v{} · 已移除 {} 个文件 · 剩余 {} 个 · 零重压 {} ms · 可在「历史 / Diff」回溯或整理瘦身）",
                            stats.new_version,
                            stats.files_removed,
                            stats.files_remaining,
                            stats.elapsed_ms
                        );
                        self.set_status(msg.clone(), StatusKind::Success);
                        self.pending_status = Some((msg, StatusKind::Success));
                        self.spawn_open(ctx.clone(), p, pw);
                    }
                    Err(e) => {
                        if e.contains("password required") {
                            if let Some(p) = self.archive_path.clone() {
                                self.pw_modal.open = true;
                                self.pw_modal.target_path = p;
                                self.pw_modal.error_msg =
                                    Some("此归档已加密，请先输入密码解锁后再移除文件".to_string());
                            }
                        }
                        self.set_status(format!("增量移除失败：{e}"), StatusKind::Error);
                    }
                },
                BgResult::Compacted(res) => match res {
                    Ok(stats) => {
                        let p = stats.archive_path.clone();
                        let pw = self.archive_password.clone();
                        let msg = format!(
                            "整理瘦身完成：{} → {}（释放 {} · 直拷 {} 块 / 重排 {} 块 / 回收 {} 死块 · {} ms）",
                            format_bytes(stats.old_archive_bytes),
                            format_bytes(stats.new_archive_bytes),
                            format_bytes(stats.bytes_reclaimed),
                            stats.chunks_kept_raw,
                            stats.chunks_repacked,
                            stats.chunks_dropped,
                            stats.elapsed_ms
                        );
                        self.set_status(msg.clone(), StatusKind::Success);
                        self.pending_status = Some((msg, StatusKind::Success));
                        self.spawn_open(ctx.clone(), p, pw);
                    }
                    Err(e) => {
                        let msg = format!("整理瘦身失败：{e}");
                        self.set_status(msg.clone(), StatusKind::Error);
                        if e.contains("password required") {
                            if let Some(p) = self.archive_path.clone() {
                                self.pw_modal.open = true;
                                self.pw_modal.target_path = p;
                                self.pw_modal.error_msg =
                                    Some("此归档已加密，请先输入密码解锁后再整理瘦身".to_string());
                            }
                        } else if let Some(p) = self.archive_path.clone() {
                            let pw = self.archive_password.clone();
                            self.pending_status = Some((msg, StatusKind::Error));
                            self.spawn_open(ctx.clone(), p, pw);
                        }
                    }
                },
                BgResult::Packed(res) => match res {
                    Ok(stats) => {
                        let ratio = if stats.raw_bytes > 0 {
                            (stats.archive_bytes as f64 / stats.raw_bytes as f64) * 100.0
                        } else {
                            100.0
                        };
                        self.pack_modal.last_created = Some(stats.output_path.clone());
                        self.set_status(
                            format!(
                                "打包完成：{}（{} → {}，{:.1}% · 去重 {} 块 · 耗时 {} ms）",
                                stats.output_path.display(),
                                format_bytes(stats.raw_bytes),
                                format_bytes(stats.archive_bytes),
                                ratio,
                                stats.deduplicated_refs,
                                stats.elapsed_ms
                            ),
                            StatusKind::Success,
                        );
                    }
                    Err(e) => {
                        self.pack_modal.error_msg = Some(e.clone());
                        self.set_status(format!("打包失败：{e}"), StatusKind::Error);
                    }
                },
                BgResult::Extracted(res) => match res {
                    Ok((stats, dest)) => {
                        self.pending_quick_extract = None;
                        self.pw_modal.open = false;
                        self.pw_modal.password.zeroize();
                        self.pw_modal.error_msg = None;
                        self.set_status(
                            format!(
                                "解压成功：{} 个文件（{}）→ {}（耗时 {} ms）",
                                stats.files_extracted,
                                format_bytes(stats.bytes_extracted),
                                dest.display(),
                                stats.elapsed_ms
                            ),
                            StatusKind::Success,
                        );
                    }
                    Err(e) => {
                        if e.contains("password required") || e.contains("wrong password") {
                            if let Some(p) = self.archive_path.clone() {
                                self.pw_modal.open = true;
                                self.pw_modal.target_path = p;
                                self.pw_modal.error_msg = Some(
                                    if e.contains("wrong password") {
                                        "密码错误，请重新输入后继续解压".to_string()
                                    } else {
                                        "此归档文件内容已加密，请输入密码解锁后继续解压".to_string()
                                    },
                                );
                            }
                        } else {
                            self.pending_quick_extract = None;
                        }
                        self.set_status(format!("解压失败：{e}"), StatusKind::Error);
                    }
                },
                BgResult::SingleExtracted(res) => match res {
                    Ok(saved) => {
                        self.set_status(
                            format!("单文件秒抽成功 → {}", saved.display()),
                            StatusKind::Success,
                        );
                    }
                    Err(e) => self.set_status(format!("提取失败：{e}"), StatusKind::Error),
                },
                BgResult::Searched { query, result } => match result {
                    Ok(report) => {
                        let ms = report.elapsed_us as f64 / 1000.0;
                        let mode = if report.used_index {
                            "索引剪枝"
                        } else {
                            "全量文本扫描"
                        };
                        self.set_status(
                            format!(
                                "搜索「{}」命中 {} 处 · 仅扫描 {}/{} 数据块（{}）· 耗时 {:.2} ms",
                                query,
                                report.hits.len(),
                                report.candidate_chunks,
                                report.total_chunks,
                                mode,
                                ms
                            ),
                            StatusKind::Success,
                        );
                        self.search_report = Some(report);
                    }
                    Err(e) => {
                        if e.contains("password required") {
                            if let Some(p) = self.archive_path.clone() {
                                self.pw_modal.open = true;
                                self.pw_modal.target_path = p;
                                self.pw_modal.error_msg =
                                    Some("此归档文件内容已加密，请输入密码解锁后再搜索".to_string());
                            }
                        }
                        self.set_status(format!("搜索失败：{e}"), StatusKind::Error);
                    }
                },
                BgResult::PreviewLoaded {
                    path,
                    highlight_line,
                    result,
                } => match result {
                    Ok(text) => {
                        self.preview_modal.open = true;
                        self.preview_modal.archive_path = path;
                        self.preview_modal.lines = text.lines().map(|l| l.to_string()).collect();
                        self.preview_modal.highlight_line = highlight_line;
                    }
                    Err(e) => {
                        if e.contains("password required") {
                            if let Some(p) = self.archive_path.clone() {
                                self.pw_modal.open = true;
                                self.pw_modal.target_path = p;
                                self.pw_modal.error_msg =
                                    Some("此归档文件内容已加密，请输入密码解锁后预览".to_string());
                            }
                        }
                        self.set_status(format!("预览失败：{e}"), StatusKind::Error);
                    }
                },
                BgResult::Verified(res) => match res {
                    Ok(report) => {
                        self.set_status(
                            format!(
                                "校验全部通过：{}/{} 块与 {} 个文件 100% 完整无篡改（{} | {:?} · 耗时 {} ms）",
                                report.chunks_checked,
                                report.chunks_checked,
                                report.files_checked,
                                report.tier.display_name(),
                                report.encryption,
                                report.elapsed_ms
                            ),
                            StatusKind::Success,
                        );
                    }
                    Err(e) => {
                        if e.contains("password required") {
                            if let Some(p) = self.archive_path.clone() {
                                self.pw_modal.open = true;
                                self.pw_modal.target_path = p;
                                self.pw_modal.error_msg =
                                    Some("请输入密码解锁后进行全量完整性校验".to_string());
                            }
                        }
                        self.set_status(format!("校验警报：{e}"), StatusKind::Error);
                    }
                },
            }
        }
    }

    fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        if dropped.is_empty() {
            return;
        }
        if self.busy_label.is_some() {
            self.set_status("当前任务正在执行，请等待完成后再拖入文件", StatusKind::Normal);
            return;
        }
        // Single Mizar or Legacy archive dropped -> open directly (unless Pack modal is open)
        if !self.pack_modal.open
            && dropped.len() == 1
            && (is_mizar_file(&dropped[0]) || detect_legacy_format(&dropped[0]).is_some())
        {
            self.spawn_open(ctx.clone(), dropped[0].clone(), None);
            return;
        }
        // Otherwise open Pack modal with dropped inputs!
        self.pack_modal.open = true;
        self.pack_modal.last_created = None;
        self.pack_modal.error_msg = None;
        for p in dropped {
            if !self.pack_modal.inputs.contains(&p) {
                self.pack_modal.inputs.push(p);
            }
        }
        self.refresh_default_pack_output();
    }

    fn refresh_default_pack_output(&mut self) {
        if self.pack_modal.inputs.is_empty() {
            return;
        }
        let first = &self.pack_modal.inputs[0];
        let ext = self.pack_modal.tier.extension();
        if self.pack_modal.output_path.trim().is_empty() {
            let stem = first
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("archive");
            let parent = first.parent().unwrap_or_else(|| Path::new("."));
            self.pack_modal.output_path = parent
                .join(format!("{stem}.{ext}"))
                .to_string_lossy()
                .into_owned();
        } else {
            self.sync_pack_output_ext();
        }
    }

    fn sync_pack_output_ext(&mut self) {
        if self.pack_modal.output_path.trim().is_empty() {
            return;
        }
        let p = PathBuf::from(self.pack_modal.output_path.trim());
        let new_ext = self.pack_modal.tier.extension();
        let replaced = match p.extension().and_then(|e| e.to_str()) {
            Some(e) if matches!(e.to_ascii_lowercase().as_str(), "mzf" | "mzb" | "mzx") => {
                p.with_extension(new_ext)
            }
            _ => self.pack_modal.tier.resolve_output_path(&p),
        };
        self.pack_modal.output_path = replaced.to_string_lossy().into_owned();
    }

    fn go_up_dir(&mut self) {
        if self.cur_dir.is_empty() {
            return;
        }
        let mut parts: Vec<&str> = self.cur_dir.split('/').filter(|s| !s.is_empty()).collect();
        parts.pop();
        self.cur_dir = parts.join("/");
        self.selected.clear();
    }

    fn toggle_preview_pane(&mut self) {
        #[cfg(windows)]
        {
            use mizar_preview::register::win::{
                register_current_user, unregister_current_user,
            };
            if self.preview_pane_enabled {
                match unregister_current_user() {
                    Ok(()) => {
                        self.preview_pane_enabled = false;
                        self.set_status("已关闭 Windows 资源管理器预览窗格与右键菜单集成", StatusKind::Normal);
                    }
                    Err(e) => self.set_status(format!("关闭系统集成失败：{e}"), StatusKind::Error),
                }
            } else {
                let exe = std::env::current_exe().unwrap_or_default();
                let dir = exe.parent().unwrap_or_else(|| Path::new("."));
                let dll = dir.join("mizar_preview.dll");
                match register_current_user(&dll, Some(&exe)) {
                    Ok(()) => {
                        self.preview_pane_enabled = true;
                        self.set_status(
                            "已开启系统集成（资源管理器右侧预览窗格 + 右键压缩/解压/转换菜单，免管理员权限）",
                            StatusKind::Success,
                        );
                    }
                    Err(e) => self.set_status(format!("启用系统集成失败：{e}"), StatusKind::Error),
                }
            }
        }
    }

    fn render_toolbar(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        let is_busy = self.busy_label.is_some();
        let has_arc = self.archive.is_some();
        let has_legacy = self.legacy.is_some();
        let pal = Palette::for_mode(self.dark_mode);

        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(7.0, 6.0);

            let new_pack_btn = if has_arc || has_legacy {
                egui::Button::new("  新建压缩  ").min_size(egui::vec2(84.0, 32.0))
            } else {
                primary_button(&pal, "  新建压缩  ", egui::vec2(84.0, 32.0))
            };
            if ui.add_enabled(!is_busy, new_pack_btn).clicked() {
                self.pack_modal.open = true;
                self.pack_modal.error_msg = None;
                self.pack_modal.last_created = None;
            }

            if ui
                .add_enabled(!is_busy, egui::Button::new("  打开归档  ").min_size(egui::vec2(84.0, 32.0)))
                .clicked()
            {
                if let Some(file) = rfd::FileDialog::new()
                    .set_title("打开压缩归档")
                    .add_filter(
                        "所有支持的归档 (*.mzf, *.mzb, *.mzx, *.zip, *.7z, *.tar.gz)",
                        &["mzf", "mzb", "mzx", "zip", "7z", "tar", "gz", "tgz"],
                    )
                    .add_filter("Mizar 归档 (*.mzf, *.mzb, *.mzx)", &["mzf", "mzb", "mzx"])
                    .add_filter("传统归档 (*.zip, *.7z, *.tar.gz)", &["zip", "7z", "tar", "gz", "tgz"])
                    .add_filter("所有文件", &["*"])
                    .pick_file()
                {
                    self.spawn_open(ctx.clone(), file, None);
                }
            }

            ui.separator();

            let extract_label = if has_legacy || self.selected.is_empty() {
                "  全部解压  ".to_string()
            } else {
                format!("  提取已选 ({})  ", self.selected.len())
            };
            let extract_btn = if has_arc || has_legacy {
                primary_button(&pal, extract_label, egui::vec2(92.0, 32.0))
            } else {
                egui::Button::new(extract_label).min_size(egui::vec2(92.0, 32.0))
            };
            if ui
                .add_enabled(!is_busy && (has_arc || has_legacy), extract_btn)
                .clicked()
            {
                self.spawn_extract(ctx.clone());
            }

            if has_legacy {
                if let Some(leg) = self.legacy.clone() {
                    if ui
                        .add_enabled(
                            !is_busy,
                            egui::Button::new("  转为 .mzb  ").min_size(egui::vec2(86.0, 32.0)),
                        )
                        .on_hover_text("零临时文件流式转换为 Mizar 均衡归档，自动建立免解压全文索引")
                        .clicked()
                    {
                        self.spawn_convert_legacy(ctx.clone(), leg.path.clone(), Tier::Balanced, leg.password.clone());
                    }
                    if ui
                        .add_enabled(
                            !is_busy,
                            egui::Button::new("  转为 .mzx  ").min_size(egui::vec2(84.0, 32.0)),
                        )
                        .on_hover_text("零临时文件流式转换为 Mizar 极限归档（超越 7z 体积）")
                        .clicked()
                    {
                        self.spawn_convert_legacy(ctx.clone(), leg.path, Tier::Extreme, leg.password);
                    }
                }
            } else {
                let viewing_latest = match (&self.archive, &self.latest_archive) {
                    (Some(cur), Some(lat)) => Arc::ptr_eq(cur, lat),
                    _ => false,
                };
                let append_tip = if has_arc && !viewing_latest {
                    "当前正在查看历史只读快照，请先在「历史 / Diff」中切回最新版本再追加"
                } else {
                    "仅向尾部追加新增或修改的文件，未变动文件零重压并保留历史快照"
                };
                if ui
                    .add_enabled(
                        !is_busy && has_arc && viewing_latest,
                        egui::Button::new("  增量追加  ").min_size(egui::vec2(80.0, 32.0)),
                    )
                    .on_hover_text(append_tip)
                    .clicked()
                {
                    self.spawn_append(ctx.clone());
                }

                let remove_label = if self.selected.is_empty() {
                    "  移除已选  ".to_string()
                } else {
                    format!("  移除已选 ({})  ", self.selected.len())
                };
                let remove_tip = if has_arc && !viewing_latest {
                    "当前正在查看历史只读快照，请先在「历史 / Diff」中切回最新版本再移除"
                } else if self.selected.is_empty() {
                    "先勾选下方列表中的文件或文件夹，即可瞬时增量移除（零重压提交新快照，历史版本仍可回溯）"
                } else {
                    "将勾选的文件/文件夹从最新版本中增量移除（零重压，可在「历史 / Diff」中回溯或整理释放空间）"
                };
                let can_remove = !is_busy && has_arc && viewing_latest && !self.selected.is_empty();
                let remove_text = if can_remove {
                    RichText::new(remove_label).color(pal.danger)
                } else {
                    RichText::new(remove_label)
                };
                if ui
                    .add_enabled(can_remove, egui::Button::new(remove_text).min_size(egui::vec2(84.0, 32.0)))
                    .on_hover_text(remove_tip)
                    .clicked()
                {
                    self.spawn_remove_selected(ctx.clone());
                }

                if ui
                    .add_enabled(
                        !is_busy && has_arc,
                        egui::Button::new("  历史 / Diff  ").min_size(egui::vec2(86.0, 32.0)),
                    )
                    .on_hover_text("查看多版本快照历史、跨版本文件差异对比、回溯历史版本或整理瘦身释放空间")
                    .clicked()
                {
                    self.open_history_modal();
                }

                if ui
                    .add_enabled(
                        !is_busy && has_arc,
                        egui::Button::new("  校验  ").min_size(egui::vec2(60.0, 32.0)),
                    )
                    .clicked()
                {
                    self.spawn_verify(ctx.clone());
                }

                if ui
                    .add_enabled(
                        !is_busy && has_arc,
                        egui::Button::new("  属性  ").min_size(egui::vec2(60.0, 32.0)),
                    )
                    .clicked()
                {
                    self.info_modal.open = true;
                }
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let theme_btn = if self.dark_mode { "浅色" } else { "深色" };
                if ui.add(egui::Button::new(theme_btn).min_size(egui::vec2(54.0, 28.0))).clicked() {
                    self.dark_mode = !self.dark_mode;
                    apply_theme(ctx, self.dark_mode);
                }
                let prev_label = if self.preview_pane_enabled {
                    RichText::new("系统集成: 开").color(pal.success)
                } else {
                    RichText::new("启用系统集成")
                };
                if ui
                    .add(egui::Button::new(prev_label).min_size(egui::vec2(94.0, 28.0)))
                    .on_hover_text("一键开关 Windows 资源管理器右侧预览窗格（Alt+P）与右键压缩/解压/转换菜单")
                    .clicked()
                {
                    self.toggle_preview_pane();
                }
                if self.active_progress.is_none() {
                    if let Some(ref label) = self.busy_label {
                        ui.spinner();
                        ui.label(RichText::new(label).color(pal.accent));
                    }
                }
            });
        });
    }

    fn render_address_and_search_bar(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        let pal = Palette::for_mode(self.dark_mode);
        ui.horizontal(|ui| {
            // Left: Up button + native address bar
            if ui
                .add_enabled(!self.cur_dir.is_empty(), egui::Button::new("↑ 上一级"))
                .clicked()
            {
                self.go_up_dir();
            }

            let crumb = if self.cur_dir.is_empty() {
                "/".to_string()
            } else {
                format!("/{}/", self.cur_dir)
            };
            egui::Frame::new()
                .fill(pal.input_bg)
                .stroke(egui::Stroke::new(1.0_f32, pal.border))
                .corner_radius(egui::CornerRadius::same(4))
                .inner_margin(egui::Margin::symmetric(8, 3))
                .show(ui, |ui| {
                    ui.label(RichText::new(crumb).monospace().color(pal.text));
                });

            // Right: Bandizip-style clean search bar
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let is_busy = self.busy_label.is_some();
                if ui
                    .add_enabled(
                        !is_busy && self.archive.is_some(),
                        egui::Button::new("  搜索  ").min_size(egui::vec2(58.0, 24.0)),
                    )
                    .clicked()
                {
                    self.spawn_search(ctx.clone());
                }
                if !self.search_query.is_empty() && ui.button("清空").clicked() {
                    self.search_query.clear();
                    self.last_executed_query.clear();
                    self.search_report = None;
                }
                ui.checkbox(&mut self.search_icase, "忽略大小写");
                ui.checkbox(&mut self.search_regex, "正则");
                let prev_content = self.search_content;
                ui.checkbox(&mut self.search_content, "搜正文");
                if prev_content != self.search_content && !self.search_query.trim().is_empty() {
                    self.spawn_search(ctx.clone());
                }

                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.search_query)
                        .desired_width(240.0)
                        .hint_text("免解压搜正文 / 文件名 (回车搜索)"),
                );
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    self.spawn_search(ctx.clone());
                }
                if self.search_query.is_empty() && self.search_report.is_some() {
                    self.search_report = None;
                    self.last_executed_query.clear();
                }
            });
        });
    }

    fn render_main_body(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        if let Some(leg) = self.legacy.clone() {
            self.render_legacy_body(ctx, ui, &leg);
            return;
        }
        let pal = Palette::for_mode(self.dark_mode);
        let Some(arc) = self.archive.clone() else {
            // Open, airy Bandizip-style native welcome canvas (no boxed cards or neon badges)
            let hovering_files = ctx.input(|i| !i.raw.hovered_files.is_empty());
            ui.centered_and_justified(|ui| {
                ui.vertical_centered(|ui| {
                    let top_pad = ((ui.available_height() - 280.0) * 0.42).max(36.0);
                    ui.add_space(top_pad);
                    if let Some(ref tex) = self.logo_texture {
                        ui.add(egui::Image::new(tex).fit_to_exact_size(egui::vec2(76.0, 76.0)));
                        ui.add_space(12.0);
                    }
                    ui.heading(RichText::new("Mizar 开阳星").size(22.0).strong().color(pal.text));
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("支持 .mzf / .mzb / .mzx 以及 .zip / .7z / .tar.gz")
                            .color(pal.muted_text),
                    );
                    ui.add_space(12.0);
                    let hint = if hovering_files {
                        RichText::new("松开鼠标即可打开压缩包或新建压缩")
                            .strong()
                            .color(pal.accent)
                    } else {
                        RichText::new("将压缩包拖入窗口打开，或将文件 / 文件夹拖入此处新建压缩")
                            .color(pal.muted_text)
                    };
                    ui.label(hint);
                    ui.add_space(20.0);
                    ui.horizontal(|ui| {
                        ui.add_space(((ui.available_width() - 252.0) * 0.5).max(0.0));
                        if ui
                            .add(egui::Button::new("  打开压缩包  ").min_size(egui::vec2(120.0, 34.0)))
                            .clicked()
                        {
                            if let Some(file) = rfd::FileDialog::new()
                                .add_filter(
                                    "支持的归档",
                                    &["mzf", "mzb", "mzx", "zip", "7z", "tar", "gz", "tgz"],
                                )
                                .add_filter("所有文件", &["*"])
                                .pick_file()
                            {
                                self.spawn_open(ctx.clone(), file, None);
                            }
                        }
                        ui.add_space(6.0);
                        if ui
                            .add(primary_button(&pal, "  新建压缩  ", egui::vec2(120.0, 34.0)))
                            .clicked()
                        {
                            self.pack_modal.open = true;
                        }
                    });
                });
            });
            return;
        };

        // Mode A: Full-text zero-extract search results table
        if self.search_content && self.search_report.is_some() {
            let hits: Vec<SearchHit> = self.search_report.as_ref().unwrap().hits.clone();
            if hits.is_empty() {
                ui.centered_and_justified(|ui| {
                    ui.label("未命中任何正文内容（已通过倒排索引毫秒剪枝）");
                });
                return;
            }

            let mut action_preview: Option<(String, usize)> = None;
            let mut action_extract: Option<String> = None;

            TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(Column::initial(260.0).at_least(140.0))
                .column(Column::exact(68.0))
                .column(Column::remainder().at_least(200.0))
                .column(Column::exact(118.0))
                .header(26.0, |mut header| {
                    header.col(|ui| {
                        ui.strong("命中文件");
                    });
                    header.col(|ui| {
                        ui.strong("行号");
                    });
                    header.col(|ui| {
                        ui.strong("命中正文内容（免解压内存直出）");
                    });
                    header.col(|ui| {
                        ui.strong("操作");
                    });
                })
                .body(|body| {
                    body.rows(28.0, hits.len(), |mut row| {
                        let hit = &hits[row.index()];
                        row.col(|ui| {
                            ui.label(RichText::new(&hit.path).monospace());
                        });
                        row.col(|ui| {
                            ui.label(
                                RichText::new(format!(":{}", hit.line_number))
                                    .monospace()
                                    .color(Color32::from_rgb(100, 185, 255)),
                            );
                        });
                        row.col(|ui| {
                            let snippet: String = hit.line_text.chars().take(120).collect();
                            ui.label(RichText::new(snippet).monospace());
                        });
                        row.col(|ui| {
                            if ui.small_button("预览").clicked() {
                                action_preview = Some((hit.path.clone(), hit.line_number));
                            }
                            if ui.small_button("提取").clicked() {
                                action_extract = Some(hit.path.clone());
                            }
                        });
                    });
                });

            if let Some((p, line)) = action_preview {
                self.spawn_preview(ctx.clone(), p, Some(line));
            }
            if let Some(p) = action_extract {
                self.spawn_extract_single(ctx.clone(), p);
            }
            return;
        }

        // Mode B: Filename filter or standard Bandizip directory browser
        let filter_q = if !self.search_content {
            self.search_query.trim().to_lowercase()
        } else {
            String::new()
        };

        enum BrowserRow<'a> {
            Folder { name: String, full_path: String },
            File { name: String, entry: &'a FileEntry },
        }

        let mut rows: Vec<BrowserRow<'_>> = Vec::new();
        if !filter_q.is_empty() {
            for e in arc.files() {
                if e.path.to_lowercase().contains(&filter_q) {
                    rows.push(BrowserRow::File {
                        name: e.path.clone(),
                        entry: e,
                    });
                }
            }
        } else {
            let prefix = if self.cur_dir.is_empty() {
                String::new()
            } else {
                format!("{}/", self.cur_dir)
            };
            let mut subdirs = BTreeSet::new();
            let mut files_here = Vec::new();
            for e in arc.files() {
                if !e.path.starts_with(&prefix) {
                    continue;
                }
                let rest = &e.path[prefix.len()..];
                if let Some(slash) = rest.find('/') {
                    subdirs.insert(rest[..slash].to_string());
                } else {
                    files_here.push((rest.to_string(), e));
                }
            }
            for d in subdirs {
                let full_path = format!("{prefix}{d}");
                rows.push(BrowserRow::Folder { name: d, full_path });
            }
            for (name, entry) in files_here {
                rows.push(BrowserRow::File { name, entry });
            }
        }

        let mut enter_dir: Option<String> = None;
        let mut preview_file: Option<String> = None;
        let mut extract_single: Option<String> = None;

        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::exact(32.0))
            .column(Column::remainder().at_least(260.0))
            .column(Column::exact(105.0))
            .column(Column::exact(76.0))
            .column(Column::exact(120.0))
            .header(26.0, |mut header| {
                header.col(|ui| {
                    let all_sel = !rows.is_empty() && self.selected.len() >= rows.len();
                    let mut chk = all_sel;
                    if ui.checkbox(&mut chk, "").changed() {
                        self.selected.clear();
                        if chk {
                            for r in &rows {
                                match r {
                                    BrowserRow::Folder { full_path, .. } => {
                                        self.selected.insert(full_path.clone());
                                    }
                                    BrowserRow::File { entry, .. } => {
                                        self.selected.insert(entry.path.clone());
                                    }
                                }
                            }
                        }
                    }
                });
                header.col(|ui| {
                    ui.strong("名称");
                });
                header.col(|ui| {
                    ui.strong("原始大小");
                });
                header.col(|ui| {
                    ui.strong("类型");
                });
                header.col(|ui| {
                    ui.strong("快捷操作");
                });
            })
            .body(|body| {
                body.rows(28.0, rows.len(), |mut row| {
                    match &rows[row.index()] {
                        BrowserRow::Folder { name, full_path } => {
                            let fp = full_path.clone();
                            row.col(|ui| {
                                let mut chk = self.selected.contains(&fp);
                                if ui.checkbox(&mut chk, "").changed() {
                                    if chk {
                                        self.selected.insert(fp.clone());
                                    } else {
                                        self.selected.remove(&fp);
                                    }
                                }
                            });
                            row.col(|ui| {
                                let resp = ui.add(
                                    egui::Label::new(
                                        RichText::new(format!("▸ {name}/"))
                                            .strong()
                                            .color(pal.folder_color),
                                    )
                                    .sense(egui::Sense::click()),
                                );
                                if resp.double_clicked() || resp.clicked() {
                                    enter_dir = Some(fp.clone());
                                }
                            });
                            row.col(|ui| {
                                ui.label(RichText::new("—").color(pal.muted_text));
                            });
                            row.col(|ui| {
                                ui.label(RichText::new("文件夹").color(pal.folder_color));
                            });
                            row.col(|ui| {
                                if ui.small_button("进入").clicked() {
                                    enter_dir = Some(fp.clone());
                                }
                            });
                        }
                        BrowserRow::File { name, entry } => {
                            let ep = entry.path.clone();
                            row.col(|ui| {
                                let mut chk = self.selected.contains(&ep);
                                if ui.checkbox(&mut chk, "").changed() {
                                    if chk {
                                        self.selected.insert(ep.clone());
                                    } else {
                                        self.selected.remove(&ep);
                                    }
                                }
                            });
                            row.col(|ui| {
                                let resp = ui.add(
                                    egui::Label::new(RichText::new(name).monospace())
                                        .sense(egui::Sense::click()),
                                );
                                if resp.double_clicked() && entry.is_text {
                                    preview_file = Some(ep.clone());
                                }
                            });
                            row.col(|ui| {
                                ui.label(RichText::new(format_bytes(entry.size)).monospace());
                            });
                            row.col(|ui| {
                                ui.label(
                                    RichText::new(if entry.is_text { "文本" } else { "二进制" })
                                        .color(pal.muted_text),
                                );
                            });
                            row.col(|ui| {
                                if entry.is_text && ui.small_button("预览").clicked() {
                                    preview_file = Some(ep.clone());
                                }
                                if ui.small_button("提取").clicked() {
                                    extract_single = Some(ep.clone());
                                }
                            });
                        }
                    }
                });
            });

        if let Some(d) = enter_dir {
            self.cur_dir = d;
            self.selected.clear();
        }
        if let Some(p) = preview_file {
            self.spawn_preview(ctx.clone(), p, None);
        }
        if let Some(p) = extract_single {
            self.spawn_extract_single(ctx.clone(), p);
        }
    }

    fn render_status_bar(&self, ui: &mut egui::Ui) {
        let pal = Palette::for_mode(self.dark_mode);
        ui.horizontal(|ui| {
            let color = match self.status_kind {
                StatusKind::Normal => pal.muted_text,
                StatusKind::Success => pal.success,
                StatusKind::Error => pal.danger,
            };
            ui.label(RichText::new(&self.status_text).color(color));

            if let Some(ref arc) = self.archive {
                let h = arc.header();
                let raw_total = self.cached_raw_total;
                let ratio = if raw_total > 0 {
                    (arc.archive_size() as f64 / raw_total as f64) * 100.0
                } else {
                    100.0
                };
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!(
                            "{} → {} ({:.1}%)  |  {}  |  {:?}  |  索引:{}",
                            format_bytes(raw_total),
                            format_bytes(arc.archive_size()),
                            ratio,
                            h.tier.display_name(),
                            h.encryption_mode,
                            if h.has_search_index() { "开" } else { "关" }
                        ))
                        .monospace()
                        .color(pal.muted_text),
                    );
                });
            }
        });
    }

    fn render_pack_modal(&mut self, ctx: &egui::Context) {
        if !self.pack_modal.open {
            return;
        }
        let mut open = self.pack_modal.open;
        let mut close_clicked = false;
        let is_busy = self.busy_label.is_some();
        let mut trigger_pack = false;
        let mut open_created: Option<(PathBuf, Option<Zeroizing<String>>)> = None;

        egui::Window::new("新建压缩文件 — Mizar")
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_width(580.0)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.spacing_mut().item_spacing = egui::vec2(8.0, 8.0);

                // Input list controls
                ui.horizontal(|ui| {
                    ui.strong("待压缩文件 / 目录（可直接拖入窗口）：");
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("清空").clicked() {
                            self.pack_modal.inputs.clear();
                        }
                        if ui.button("+ 添加文件夹").clicked() {
                            if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                                if !self.pack_modal.inputs.contains(&dir) {
                                    self.pack_modal.inputs.push(dir);
                                    self.refresh_default_pack_output();
                                }
                            }
                        }
                        if ui.button("+ 添加文件").clicked() {
                            if let Some(files) = rfd::FileDialog::new().pick_files() {
                                for f in files {
                                    if !self.pack_modal.inputs.contains(&f) {
                                        self.pack_modal.inputs.push(f);
                                    }
                                }
                                self.refresh_default_pack_output();
                            }
                        }
                    });
                });

                egui::Frame::group(ui.style()).show(ui, |ui| {
                    egui::ScrollArea::vertical().max_height(110.0).show(ui, |ui| {
                        if self.pack_modal.inputs.is_empty() {
                            ui.label(RichText::new("尚未添加文件，点击上方按钮或直接把文件/文件夹拖进窗口").weak());
                        } else {
                            let mut remove_idx = None;
                            for (i, p) in self.pack_modal.inputs.iter().enumerate() {
                                ui.horizontal(|ui| {
                                    let kind = if p.is_dir() { "[目录]" } else { "[文件]" };
                                    ui.label(RichText::new(format!("{kind} {}", p.display())).monospace());
                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        if ui.small_button("移除").clicked() {
                                            remove_idx = Some(i);
                                        }
                                    });
                                });
                            }
                            if let Some(i) = remove_idx {
                                self.pack_modal.inputs.remove(i);
                            }
                        }
                    });
                });

                // Output path
                ui.horizontal(|ui| {
                    ui.label("输出路径：");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.pack_modal.output_path)
                            .desired_width(390.0)
                            .hint_text("例如 D:\\Backup\\archive.mzb"),
                    );
                    if ui.button("浏览...").clicked() {
                        let ext = self.pack_modal.tier.extension();
                        if let Some(path) = rfd::FileDialog::new()
                            .add_filter("Mizar 归档", &[ext])
                            .save_file()
                        {
                            self.pack_modal.output_path =
                                self.pack_modal.tier.resolve_output_path(&path).to_string_lossy().into_owned();
                        }
                    }
                });

                // 3-tier selector (.mzf / .mzb / .mzx)
                ui.horizontal(|ui| {
                    ui.label("压缩挡位：");
                    let old_tier = self.pack_modal.tier;
                    ui.selectable_value(&mut self.pack_modal.tier, Tier::Fast, "极速 (.mzf · LZ4)");
                    ui.selectable_value(
                        &mut self.pack_modal.tier,
                        Tier::Balanced,
                        "均衡 (.mzb · 默认推荐)",
                    );
                    ui.selectable_value(
                        &mut self.pack_modal.tier,
                        Tier::Extreme,
                        "极限 (.mzx · LZMA2)",
                    );
                    if old_tier != self.pack_modal.tier {
                        self.sync_pack_output_ext();
                    }
                });

                // Encryption & Search Index
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.checkbox(
                        &mut self.pack_modal.enable_encrypt,
                        "启用核心加密保护（Argon2id + XChaCha20-Poly1305）",
                    );
                    if self.pack_modal.enable_encrypt {
                        ui.horizontal(|ui| {
                            ui.label("设置密码：");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.pack_modal.password)
                                    .password(true)
                                    .desired_width(170.0),
                            );
                            ui.label("确认密码：");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.pack_modal.password_confirm)
                                    .password(true)
                                    .desired_width(170.0),
                            );
                        });
                        ui.horizontal(|ui| {
                            ui.checkbox(
                                &mut self.pack_modal.stealth_mode,
                                "全包隐身加密（同时隐藏文件名与搜索索引）",
                            );
                            ui.checkbox(&mut self.pack_modal.kdf_high, "高密强度 (256 MiB)");
                        });
                    }
                    ui.separator();
                    ui.checkbox(
                        &mut self.pack_modal.build_index,
                        "建立免解压全文检索索引（默认开启，自动跳过图片/视频）",
                    );
                });

                if let Some(ref err) = self.pack_modal.error_msg {
                    ui.label(RichText::new(err).color(Color32::from_rgb(240, 100, 100)));
                }
                if let Some(ref ap) = self.active_progress {
                    if ap.is_pack {
                        render_progress_card(ui, ap);
                    }
                }
                if let Some(ref created) = self.pack_modal.last_created {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("已生成：{}", created.display()))
                                .color(Color32::from_rgb(76, 200, 120)),
                        );
                        if ui.button("立即打开查看").clicked() {
                            let pw = if self.pack_modal.enable_encrypt {
                                Some(Zeroizing::new(self.pack_modal.password.clone()))
                            } else {
                                None
                            };
                            open_created = Some((created.clone(), pw));
                        }
                    });
                }

                let pal = Palette::for_mode(self.dark_mode);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add_enabled(
                            !is_busy,
                            primary_button(&pal, "  开始压缩  ", egui::vec2(106.0, 34.0)),
                        )
                        .clicked()
                    {
                        trigger_pack = true;
                    }
                    if ui.button("关闭").clicked() {
                        close_clicked = true;
                    }
                });
            });

        self.pack_modal.open = open && !close_clicked;
        if !self.pack_modal.open {
            self.pack_modal.password.zeroize();
            self.pack_modal.password_confirm.zeroize();
        }
        if trigger_pack {
            self.spawn_pack(ctx.clone());
        }
        if let Some((path, pw)) = open_created {
            self.pack_modal.open = false;
            self.pack_modal.password.zeroize();
            self.pack_modal.password_confirm.zeroize();
            self.spawn_open(ctx.clone(), path, pw);
        }
    }

    fn render_password_modal(&mut self, ctx: &egui::Context) {
        if !self.pw_modal.open {
            return;
        }
        let mut open = self.pw_modal.open;
        let mut close_clicked = false;
        let mut submit = false;

        egui::Window::new("解锁加密归档")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(380.0)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(
                    RichText::new(format!(
                        "文件：{}",
                        self.pw_modal
                            .target_path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("")
                    ))
                    .monospace(),
                );
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.pw_modal.password)
                            .password(!self.pw_modal.show_password)
                            .desired_width(240.0)
                            .hint_text("请输入解密密码"),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        submit = true;
                    }
                    ui.checkbox(&mut self.pw_modal.show_password, "显示");
                });
                if let Some(ref err) = self.pw_modal.error_msg {
                    ui.label(RichText::new(err).color(Color32::from_rgb(240, 100, 100)));
                }
                ui.add_space(6.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("解锁").clicked() {
                        submit = true;
                    }
                    if ui.button("取消").clicked() {
                        close_clicked = true;
                    }
                });
            });

        self.pw_modal.open = open && !close_clicked;
        if !self.pw_modal.open {
            self.pw_modal.password.zeroize();
            self.pending_quick_extract = None;
        }
        if submit {
            let p = self.pw_modal.target_path.clone();
            let pw = Zeroizing::new(std::mem::take(&mut self.pw_modal.password));
            if let Some((qe_path, to_sub)) = self.pending_quick_extract.clone() {
                if qe_path == p {
                    self.spawn_quick_extract(ctx.clone(), qe_path, to_sub, Some(pw));
                    return;
                }
            }
            self.spawn_open(ctx.clone(), p, Some(pw));
        }
    }

    fn render_preview_modal(&mut self, ctx: &egui::Context) {
        if !self.preview_modal.open {
            return;
        }
        let mut open = self.preview_modal.open;
        let mut do_extract = false;
        let title = format!("内存无痕预览 — {}", self.preview_modal.archive_path);

        egui::Window::new(title)
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_size([740.0, 460.0])
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("直接在内存中按需解密展示，硬盘不落任何明文临时文件")
                            .color(Color32::from_rgb(76, 200, 120)),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("单独提取此文件").clicked() {
                            do_extract = true;
                        }
                    });
                });
                ui.separator();

                let row_h = ui.text_style_height(&egui::TextStyle::Monospace) + 2.0;
                let total_lines = self.preview_modal.lines.len();
                egui::ScrollArea::both().show_rows(ui, row_h, total_lines, |ui, row_range| {
                    for idx in row_range {
                        let line_no = idx + 1;
                        let line = &self.preview_modal.lines[idx];
                        let is_hl = self.preview_modal.highlight_line == Some(line_no);
                        let row_text = format!("{line_no:>6} | {line}");
                        if is_hl {
                            ui.label(
                                RichText::new(row_text)
                                    .monospace()
                                    .background_color(Color32::from_rgb(35, 95, 165))
                                    .color(Color32::WHITE),
                            );
                        } else {
                            ui.label(RichText::new(row_text).monospace());
                        }
                    }
                });
            });

        self.preview_modal.open = open;
        if do_extract {
            let p = self.preview_modal.archive_path.clone();
            self.spawn_extract_single(ctx.clone(), p);
        }
    }

    fn render_info_modal(&mut self, ctx: &egui::Context) {
        if !self.info_modal.open {
            return;
        }
        let Some(ref arc) = self.archive else {
            self.info_modal.open = false;
            return;
        };
        let mut open = self.info_modal.open;
        let h = arc.header();
        let raw_total = self.cached_raw_total;

        egui::Window::new("归档属性与安全信息")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(420.0)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                egui::Grid::new("info_grid").num_columns(2).spacing([14.0, 6.0]).show(ui, |ui| {
                    ui.strong("文件路径");
                    ui.label(
                        self.archive_path
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default(),
                    );
                    ui.end_row();

                    ui.strong("格式版本");
                    ui.label(format!("MZAR v{}.{}", h.version_major, h.version_minor));
                    ui.end_row();

                    ui.strong("压缩挡位");
                    ui.label(h.tier.display_name());
                    ui.end_row();

                    ui.strong("加密模式");
                    ui.label(format!("{:?}", h.encryption_mode));
                    ui.end_row();

                    if h.encryption_mode.is_encrypted() {
                        ui.strong("口令派生");
                        ui.label(format!(
                            "Argon2id ({} MiB / {} iters / {} lanes)",
                            h.kdf_mem_kib / 1024,
                            h.kdf_iters,
                            h.kdf_parallel
                        ));
                        ui.end_row();
                    }

                    ui.strong("免解压索引");
                    ui.label(if h.has_search_index() { "已内置启用" } else { "未启用" });
                    ui.end_row();

                    ui.strong("文件 / 块数");
                    ui.label(format!("{} 文件 / {} 独立去重块", arc.files().len(), arc.chunk_count()));
                    ui.end_row();

                    ui.strong("体积变化");
                    ui.label(format!(
                        "{} → {}",
                        format_bytes(raw_total),
                        format_bytes(arc.archive_size())
                    ));
                    ui.end_row();
                });
            });
        self.info_modal.open = open;
    }

    fn render_progress_modal(&self, ctx: &egui::Context) {
        let Some(ref ap) = self.active_progress else {
            return;
        };
        // If packing and the Pack modal is open, progress is already embedded inside Pack modal!
        if ap.is_pack && self.pack_modal.open {
            return;
        }
        egui::Window::new(&ap.title)
            .collapsible(false)
            .resizable(false)
            .default_width(460.0)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                render_progress_card(ui, ap);
            });
    }
}

fn render_progress_card(ui: &mut egui::Ui, ap: &ActiveProgress) {
    let elapsed_s = ap.started_at.elapsed().as_secs_f64();
    let speed_str = if ap.event.done_bytes > 0 && elapsed_s > 0.05 {
        let bps = (ap.event.done_bytes as f64 / elapsed_s) as u64;
        format!("{}/s", format_bytes(bps))
    } else {
        "—".to_string()
    };

    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.strong(&ap.event.phase);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(
                    RichText::new(format!("已用 {:.1}s · 速度 {}", elapsed_s, speed_str))
                        .monospace()
                        .weak(),
                );
            });
        });
        ui.add_space(6.0);
        ui.add(
            egui::ProgressBar::new(ap.event.fraction)
                .desired_width(ui.available_width())
                .fill(Color32::from_rgb(0, 103, 192))
                .show_percentage()
                .animate(true),
        );
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let detail = if ap.event.detail.chars().count() > 48 {
                let tail: String = ap
                    .event
                    .detail
                    .chars()
                    .rev()
                    .take(45)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect();
                format!("...{tail}")
            } else {
                ap.event.detail.clone()
            };
            ui.label(RichText::new(detail).monospace().weak());
            if ap.event.total_bytes > 0 {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!(
                            "{} / {}",
                            format_bytes(ap.event.done_bytes),
                            format_bytes(ap.event.total_bytes)
                        ))
                        .monospace()
                        .weak(),
                    );
                });
            }
        });
    });
}

impl MizarApp {
    fn render_legacy_body(
        &mut self,
        ctx: &egui::Context,
        ui: &mut egui::Ui,
        leg: &LegacyArchiveView,
    ) {
        let filter_q = self.search_query.trim().to_lowercase();
        enum LegacyRow<'a> {
            Folder { name: String, full_path: String },
            File { name: String, entry: &'a LegacyFileEntry },
        }
        let mut rows: Vec<LegacyRow<'_>> = Vec::new();
        if !filter_q.is_empty() {
            for e in &leg.entries {
                if e.path.to_lowercase().contains(&filter_q) {
                    rows.push(LegacyRow::File {
                        name: e.path.clone(),
                        entry: e,
                    });
                }
            }
        } else {
            let prefix = if self.cur_dir.is_empty() {
                String::new()
            } else {
                format!("{}/", self.cur_dir)
            };
            let mut subdirs = BTreeSet::new();
            let mut files_here = Vec::new();
            for e in &leg.entries {
                if !e.path.starts_with(&prefix) {
                    continue;
                }
                let rest = &e.path[prefix.len()..];
                if let Some(slash) = rest.find('/') {
                    subdirs.insert(rest[..slash].to_string());
                } else {
                    files_here.push((rest.to_string(), e));
                }
            }
            for d in subdirs {
                let full_path = format!("{prefix}{d}");
                rows.push(LegacyRow::Folder { name: d, full_path });
            }
            for (name, entry) in files_here {
                rows.push(LegacyRow::File { name, entry });
            }
        }

        let mut enter_dir: Option<String> = None;
        let mut preview_file: Option<String> = None;
        let mut extract_single: Option<String> = None;

        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::remainder().at_least(260.0))
            .column(Column::exact(105.0))
            .column(Column::exact(76.0))
            .column(Column::exact(120.0))
            .header(26.0, |mut header| {
                header.col(|ui| {
                    ui.strong(format!("名称 [传统 {} 归档]", leg.format.display_name()));
                });
                header.col(|ui| {
                    ui.strong("原始大小");
                });
                header.col(|ui| {
                    ui.strong("类型");
                });
                header.col(|ui| {
                    ui.strong("快捷操作");
                });
            })
            .body(|body| {
                body.rows(28.0, rows.len(), |mut row| match &rows[row.index()] {
                    LegacyRow::Folder { name, full_path } => {
                        let fp = full_path.clone();
                        row.col(|ui| {
                            let resp = ui.add(
                                egui::Label::new(RichText::new(format!("[目录] {name}/")).strong())
                                    .sense(egui::Sense::click()),
                            );
                            if resp.double_clicked() || resp.clicked() {
                                enter_dir = Some(fp.clone());
                            }
                        });
                        row.col(|ui| {
                            ui.label("—");
                        });
                        row.col(|ui| {
                            ui.label("文件夹");
                        });
                        row.col(|ui| {
                            if ui.small_button("进入").clicked() {
                                enter_dir = Some(fp.clone());
                            }
                        });
                    }
                    LegacyRow::File { name, entry } => {
                        let ep = entry.path.clone();
                        row.col(|ui| {
                            let resp = ui.add(
                                egui::Label::new(RichText::new(name).monospace())
                                    .sense(egui::Sense::click()),
                            );
                            if resp.double_clicked() && entry.is_text {
                                preview_file = Some(ep.clone());
                            }
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(format_bytes(entry.size)).monospace());
                        });
                        row.col(|ui| {
                            ui.label(if entry.is_text { "文本" } else { "二进制" });
                        });
                        row.col(|ui| {
                            if entry.is_text && ui.small_button("预览").clicked() {
                                preview_file = Some(ep.clone());
                            }
                            if ui.small_button("提取").clicked() {
                                extract_single = Some(ep.clone());
                            }
                        });
                    }
                });
            });

        if let Some(d) = enter_dir {
            self.cur_dir = d;
        }
        if let Some(p) = preview_file {
            self.spawn_preview(ctx.clone(), p, None);
        }
        if let Some(p) = extract_single {
            self.spawn_extract_single(ctx.clone(), p);
        }
    }

    fn render_history_modal(&mut self, ctx: &egui::Context) {
        if !self.history_modal.open {
            return;
        }
        let Some(arc) = self.latest_archive.clone() else {
            self.history_modal.open = false;
            return;
        };
        let mut open = self.history_modal.open;
        let mut switch_to_ver: Option<usize> = None;
        let mut recompute_diff = false;
        let mut do_compact = false;
        let is_busy = self.busy_label.is_some();

        egui::Window::new("历史快照与跨版本 Diff")
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_size([660.0, 460.0])
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "共 {} 个不可变历史快照（尾部追加/移除，旧版本可回溯）",
                            self.history_modal.snapshots.len()
                        ))
                        .weak(),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let compact_text = if self.history_modal.snapshots.len() >= 2 {
                            RichText::new("整理瘦身 (释放空间)")
                                .strong()
                                .color(Color32::from_rgb(240, 185, 70))
                        } else {
                            RichText::new("整理瘦身 (释放空间)")
                        };
                        if ui
                            .add_enabled(!is_busy, egui::Button::new(compact_text))
                            .on_hover_text("丢弃已删除文件、废弃块与历史旧快照，直拷活跃块并重排部分废弃固实块，物理缩小压缩包体积")
                            .clicked()
                        {
                            do_compact = true;
                        }
                    });
                });
                ui.add_space(6.0);

                egui::Frame::group(ui.style()).show(ui, |ui| {
                    egui::ScrollArea::vertical().id_salt("snap_list").max_height(140.0).show(ui, |ui| {
                        for s in &self.history_modal.snapshots {
                            ui.horizontal(|ui| {
                                let is_cur = s.version == self.history_modal.active_version;
                                let tag = if is_cur {
                                    RichText::new(format!("● v{}", s.version))
                                        .strong()
                                        .color(Color32::from_rgb(76, 200, 120))
                                } else {
                                    RichText::new(format!("  v{}", s.version)).strong()
                                };
                                ui.label(tag);
                                ui.label(
                                    RichText::new(format!(
                                        "{} 文件 · {} · {} 块",
                                        s.file_count,
                                        format_bytes(s.raw_bytes),
                                        s.chunk_count
                                    ))
                                    .monospace(),
                                );
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if !is_cur && ui.small_button("切换到此版本浏览/提取").clicked() {
                                        switch_to_ver = Some(s.version);
                                    }
                                });
                            });
                        }
                    });
                });

                ui.add_space(8.0);
                if self.history_modal.snapshots.len() >= 2 {
                    let max_v = self.history_modal.snapshots.len();
                    ui.horizontal(|ui| {
                        ui.strong("版本差异对比：");
                        egui::ComboBox::from_id_salt("diff_from")
                            .selected_text(format!("v{}", self.history_modal.diff_from))
                            .width(64.0)
                            .show_ui(ui, |ui| {
                                for v in 1..=max_v {
                                    if ui.selectable_value(&mut self.history_modal.diff_from, v, format!("v{v}")).changed() {
                                        recompute_diff = true;
                                    }
                                }
                            });
                        ui.label("→");
                        egui::ComboBox::from_id_salt("diff_to")
                            .selected_text(format!("v{}", self.history_modal.diff_to))
                            .width(64.0)
                            .show_ui(ui, |ui| {
                                for v in 1..=max_v {
                                    if ui.selectable_value(&mut self.history_modal.diff_to, v, format!("v{v}")).changed() {
                                        recompute_diff = true;
                                    }
                                }
                            });
                        ui.label(RichText::new(format!("共 {} 处变更", self.history_modal.diffs.len())).weak());
                    });
                    ui.separator();

                    egui::ScrollArea::vertical().id_salt("diff_list").show(ui, |ui| {
                        if self.history_modal.diffs.is_empty() {
                            ui.label(RichText::new("这两个版本之间文件完全一致，无差异").weak());
                        } else {
                            for d in &self.history_modal.diffs {
                                ui.horizontal(|ui| {
                                    match d.kind {
                                        DiffKind::Added => {
                                            ui.label(
                                                RichText::new("+ 新增")
                                                    .strong()
                                                    .color(Color32::from_rgb(76, 200, 120)),
                                            );
                                            ui.label(RichText::new(&d.path).monospace());
                                            ui.label(
                                                RichText::new(format!(
                                                    "({})",
                                                    format_bytes(d.new_size.unwrap_or(0))
                                                ))
                                                .weak(),
                                            );
                                        }
                                        DiffKind::Modified => {
                                            ui.label(
                                                RichText::new("~ 修改")
                                                    .strong()
                                                    .color(Color32::from_rgb(240, 185, 70)),
                                            );
                                            ui.label(RichText::new(&d.path).monospace());
                                            ui.label(
                                                RichText::new(format!(
                                                    "({} → {})",
                                                    format_bytes(d.old_size.unwrap_or(0)),
                                                    format_bytes(d.new_size.unwrap_or(0))
                                                ))
                                                .weak(),
                                            );
                                        }
                                        DiffKind::Removed => {
                                            ui.label(
                                                RichText::new("- 删除")
                                                    .strong()
                                                    .color(Color32::from_rgb(240, 100, 100)),
                                            );
                                            ui.label(RichText::new(&d.path).monospace());
                                            ui.label(
                                                RichText::new(format!(
                                                    "({})",
                                                    format_bytes(d.old_size.unwrap_or(0))
                                                ))
                                                .weak(),
                                            );
                                        }
                                    }
                                });
                            }
                        }
                    });
                } else {
                    ui.label(
                        RichText::new("当前归档仅有 1 个快照（v1）。点击工具栏「增量追加」或勾选文件点击「移除已选」后，即可在此对比版本变化、回溯旧版本或整理瘦身。")
                            .weak(),
                    );
                }

                if let Some(ref err) = self.history_modal.error_msg {
                    ui.label(RichText::new(err).color(Color32::from_rgb(240, 100, 100)));
                }
            });

        self.history_modal.open = open;
        if do_compact {
            self.history_modal.open = false;
            self.spawn_compact(ctx.clone());
            return;
        }
        if recompute_diff {
            match arc.diff_snapshots(self.history_modal.diff_from, self.history_modal.diff_to) {
                Ok(d) => {
                    self.history_modal.diffs = d;
                    self.history_modal.error_msg = None;
                }
                Err(e) => self.history_modal.error_msg = Some(e.to_string()),
            }
        }
        if let Some(ver) = switch_to_ver {
            let max_v = self.history_modal.snapshots.len();
            if ver == max_v {
                let raw_total: u64 = arc.files().iter().map(|f| f.size).sum();
                self.archive = Some(arc);
                self.cached_raw_total = raw_total;
                self.history_modal.active_version = ver;
                self.cur_dir.clear();
                self.selected.clear();
                self.search_report = None;
                self.set_status(format!("已切回最新快照 v{ver}"), StatusKind::Success);
            } else {
                match arc.open_snapshot(ver) {
                    Ok(hist_arc) => {
                        let raw_total: u64 = hist_arc.files().iter().map(|f| f.size).sum();
                        self.archive = Some(Arc::new(hist_arc));
                        self.cached_raw_total = raw_total;
                        self.history_modal.active_version = ver;
                        self.cur_dir.clear();
                        self.selected.clear();
                        self.search_report = None;
                        self.set_status(
                            format!("已切换到历史快照 v{ver}（支持只读浏览、搜索与回溯提取）"),
                            StatusKind::Success,
                        );
                    }
                    Err(e) => self.history_modal.error_msg = Some(e.to_string()),
                }
            }
        }
    }
}

impl eframe::App for MizarApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_bg(ctx);
        self.handle_dropped_files(ctx);

        let pal = Palette::for_mode(self.dark_mode);
        egui::TopBottomPanel::top("toolbar_panel")
            .frame(
                egui::Frame::new()
                    .fill(pal.surface_bg)
                    .stroke(egui::Stroke::new(1.0_f32, pal.border))
                    .inner_margin(egui::Margin::symmetric(12, 8)),
            )
            .show(ctx, |ui| {
                self.render_toolbar(ctx, ui);
                ui.add_space(3.0);
                ui.separator();
                ui.add_space(3.0);
                self.render_address_and_search_bar(ctx, ui);
            });

        egui::TopBottomPanel::bottom("status_panel")
            .frame(
                egui::Frame::new()
                    .fill(pal.surface_bg)
                    .stroke(egui::Stroke::new(1.0_f32, pal.border))
                    .inner_margin(egui::Margin::symmetric(12, 6)),
            )
            .show(ctx, |ui| {
                self.render_status_bar(ui);
            });

        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(pal.canvas_bg)
                    .inner_margin(egui::Margin::symmetric(10, 6)),
            )
            .show(ctx, |ui| {
                self.render_main_body(ctx, ui);
            });

        self.render_pack_modal(ctx);
        self.render_password_modal(ctx);
        self.render_preview_modal(ctx);
        self.render_info_modal(ctx);
        self.render_history_modal(ctx);
        self.render_progress_modal(ctx);

        if self.active_progress.is_some() {
            ctx.request_repaint_after(Duration::from_millis(50));
        }
    }
}

fn setup_cjk_fonts(ctx: &egui::Context) {
    let candidates = [
        "C:\\Windows\\Fonts\\msyh.ttc",
        "C:\\Windows\\Fonts\\simhei.ttf",
        "C:\\Windows\\Fonts\\msyh.ttf",
        "/System/Library/Fonts/PingFang.ttc",
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    ];
    let mut fonts = egui::FontDefinitions::default();
    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("cjk".to_owned(), Arc::new(egui::FontData::from_owned(bytes)));
            fonts
                .families
                .entry(egui::FontFamily::Proportional)
                .or_default()
                .insert(0, "cjk".to_owned());
            fonts
                .families
                .entry(egui::FontFamily::Monospace)
                .or_default()
                .push("cjk".to_owned());
            break;
        }
    }
    ctx.set_fonts(fonts);
}

struct Palette {
    canvas_bg: Color32,
    surface_bg: Color32,
    border: Color32,
    input_bg: Color32,
    accent: Color32,
    accent_border: Color32,
    success: Color32,
    danger: Color32,
    folder_color: Color32,
    text: Color32,
    muted_text: Color32,
}

impl Palette {
    fn for_mode(dark: bool) -> Self {
        if dark {
            // Native Windows 11 Fluent Dark (crisp neutral layers, zero neon)
            Self {
                canvas_bg: Color32::from_rgb(24, 24, 24),
                surface_bg: Color32::from_rgb(34, 34, 34),
                border: Color32::from_rgb(52, 52, 52),
                input_bg: Color32::from_rgb(20, 20, 20),
                accent: Color32::from_rgb(0, 120, 212),
                accent_border: Color32::from_rgb(24, 138, 226),
                success: Color32::from_rgb(84, 196, 120),
                danger: Color32::from_rgb(240, 108, 108),
                folder_color: Color32::from_rgb(232, 185, 76),
                text: Color32::from_rgb(242, 242, 242),
                muted_text: Color32::from_rgb(158, 158, 158),
            }
        } else {
            // Native Windows 11 Fluent Light (pure white canvas, Bandizip clarity)
            Self {
                canvas_bg: Color32::from_rgb(255, 255, 255),
                surface_bg: Color32::from_rgb(243, 243, 243),
                border: Color32::from_rgb(224, 224, 224),
                input_bg: Color32::from_rgb(255, 255, 255),
                accent: Color32::from_rgb(0, 103, 192),
                accent_border: Color32::from_rgb(0, 90, 170),
                success: Color32::from_rgb(16, 124, 65),
                danger: Color32::from_rgb(196, 43, 28),
                folder_color: Color32::from_rgb(194, 125, 14),
                text: Color32::from_rgb(26, 26, 26),
                muted_text: Color32::from_rgb(96, 96, 96),
            }
        }
    }
}

fn primary_button(pal: &Palette, label: impl Into<String>, min_size: egui::Vec2) -> egui::Button<'static> {
    egui::Button::new(RichText::new(label.into()).color(Color32::WHITE))
        .fill(pal.accent)
        .stroke(egui::Stroke::new(1.0_f32, pal.accent_border))
        .corner_radius(egui::CornerRadius::same(4))
        .min_size(min_size)
}

fn apply_theme(ctx: &egui::Context, dark: bool) {
    let mut style = (*ctx.style()).clone();
    let pal = Palette::for_mode(dark);

    let mut v = if dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };

    v.panel_fill = pal.canvas_bg;
    v.window_fill = pal.surface_bg;
    v.window_stroke = egui::Stroke::new(1.0_f32, pal.border);
    v.window_corner_radius = egui::CornerRadius::same(8);
    v.extreme_bg_color = pal.input_bg;
    v.faint_bg_color = if dark {
        Color32::from_rgb(30, 30, 30)
    } else {
        Color32::from_rgb(248, 248, 248)
    };
    v.override_text_color = Some(pal.text);

    v.selection.bg_fill = if dark {
        Color32::from_rgb(0, 103, 192)
    } else {
        Color32::from_rgb(204, 232, 255)
    };
    v.selection.stroke = egui::Stroke::new(1.0_f32, pal.accent);

    let r = egui::CornerRadius::same(4);
    v.widgets.noninteractive.bg_fill = pal.surface_bg;
    v.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0_f32, pal.border);
    v.widgets.noninteractive.corner_radius = r;
    v.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0_f32, pal.text);

    v.widgets.inactive.bg_fill = if dark {
        Color32::from_rgb(45, 45, 45)
    } else {
        Color32::from_rgb(255, 255, 255)
    };
    v.widgets.inactive.weak_bg_fill = v.widgets.inactive.bg_fill;
    v.widgets.inactive.bg_stroke = egui::Stroke::new(
        1.0_f32,
        if dark {
            Color32::from_rgb(64, 64, 64)
        } else {
            Color32::from_rgb(212, 212, 212)
        },
    );
    v.widgets.inactive.corner_radius = r;
    v.widgets.inactive.fg_stroke = egui::Stroke::new(1.0_f32, pal.text);

    v.widgets.hovered.bg_fill = if dark {
        Color32::from_rgb(56, 56, 56)
    } else {
        Color32::from_rgb(244, 244, 244)
    };
    v.widgets.hovered.weak_bg_fill = v.widgets.hovered.bg_fill;
    v.widgets.hovered.bg_stroke = egui::Stroke::new(
        1.0_f32,
        if dark {
            Color32::from_rgb(84, 84, 84)
        } else {
            Color32::from_rgb(184, 184, 184)
        },
    );
    v.widgets.hovered.corner_radius = r;
    v.widgets.hovered.fg_stroke = egui::Stroke::new(1.0_f32, pal.text);

    v.widgets.active.bg_fill = if dark {
        Color32::from_rgb(66, 66, 66)
    } else {
        Color32::from_rgb(232, 232, 232)
    };
    v.widgets.active.weak_bg_fill = v.widgets.active.bg_fill;
    v.widgets.active.bg_stroke = egui::Stroke::new(1.0_f32, pal.accent);
    v.widgets.active.corner_radius = r;
    v.widgets.active.fg_stroke = egui::Stroke::new(1.0_f32, pal.text);

    v.widgets.open.bg_fill = v.widgets.hovered.bg_fill;
    v.widgets.open.bg_stroke = egui::Stroke::new(1.0_f32, pal.accent);
    v.widgets.open.corner_radius = r;

    style.visuals = v;
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.spacing.item_spacing = egui::vec2(7.0, 6.0);
    ctx.set_style(style);
}

fn is_preview_pane_registered() -> bool {
    #[cfg(windows)]
    {
        mizar_preview::register::win::registered_dll_path()
            .map(|p| p.exists())
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn unique_output_path(desired: &Path) -> PathBuf {
    if !desired.exists() {
        return desired.to_path_buf();
    }
    let parent = desired.parent().unwrap_or_else(|| Path::new("."));
    let stem = desired
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("archive");
    let ext = desired.extension().and_then(|e| e.to_str());
    for i in 1..=9999 {
        let candidate = match ext {
            Some(e) => parent.join(format!("{stem} ({i}).{e}")),
            None => parent.join(format!("{stem} ({i})")),
        };
        if !candidate.exists() {
            return candidate;
        }
    }
    desired.to_path_buf()
}

fn strip_archive_stem(path: &Path) -> String {
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("archive");
    let lower = fname.to_ascii_lowercase();
    if lower.ends_with(".tar.gz") && fname.len() > 7 {
        fname[..fname.len() - 7].to_string()
    } else {
        path.file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("archive")
            .to_string()
    }
}

fn is_mizar_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| matches!(e.to_ascii_lowercase().as_str(), "mzf" | "mzb" | "mzx"))
        .unwrap_or(false)
}

fn format_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut idx = 0;
    while v >= 1024.0 && idx < UNITS.len() - 1 {
        v /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{n} B")
    } else {
        format!("{v:.2} {}", UNITS[idx])
    }
}
