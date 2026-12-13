use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Instant;

use rayon::prelude::*;
use walkdir::WalkDir;
use zeroize::Zeroizing;

use crate::volumes::{is_first_split_volume_path, is_split_volume_path};
use crate::{MizarArchive, MizarError, SearchOptions};

#[derive(Debug, Clone)]
pub struct MultiSearchOptions {
    pub regex: bool,
    pub case_insensitive: bool,
    pub recursive: bool,
    pub max_matches: Option<usize>,
    pub passwords: Vec<Zeroizing<String>>,
}

impl Default for MultiSearchOptions {
    fn default() -> Self {
        Self {
            regex: false,
            case_insensitive: true,
            recursive: true,
            max_matches: Some(2000),
            passwords: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct MultiArchiveHit {
    pub archive_path: PathBuf,
    pub archive_name: String,
    pub path: String,
    pub line_number: usize,
    pub line_text: String,
}

#[derive(Debug, Clone)]
pub struct MultiSearchReport {
    pub archives_discovered: usize,
    pub archives_searched: usize,
    pub archives_matched: usize,
    pub archives_skipped_locked: usize,
    pub archives_failed: usize,
    pub candidate_chunks: usize,
    pub total_chunks: usize,
    pub elapsed_ms: u128,
    pub hits: Vec<MultiArchiveHit>,
}

fn is_searchable_mizar_path(path: &Path) -> bool {
    if is_split_volume_path(path) {
        return is_first_split_volume_path(path);
    }
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| matches!(e.to_ascii_lowercase().as_str(), "mzf" | "mzb" | "mzx"))
        .unwrap_or(false)
}

/// Discovers all `.mzf / .mzb / .mzx` archives (and `.001` split volume heads) under the given files/folders.
pub fn discover_mizar_archives(targets: &[PathBuf], recursive: bool) -> Vec<PathBuf> {
    let mut set = BTreeSet::new();
    for target in targets {
        if target.is_file() {
            if is_searchable_mizar_path(target) {
                set.insert(target.clone());
            }
        } else if target.is_dir() {
            let mut walker = WalkDir::new(target).follow_links(false);
            if !recursive {
                walker = walker.max_depth(1);
            }
            for ent in walker.into_iter().flatten() {
                if ent.file_type().is_file() && is_searchable_mizar_path(ent.path()) {
                    set.insert(ent.path().to_path_buf());
                }
            }
        }
    }
    set.into_iter().collect()
}

enum SingleArchiveOutcome {
    Searched {
        hits: Vec<MultiArchiveHit>,
        candidate_chunks: usize,
        total_chunks: usize,
    },
    Locked,
    Failed,
}

fn open_for_multi_search(
    path: &Path,
    passwords: &[Zeroizing<String>],
) -> Result<MizarArchive, Option<MizarError>> {
    match MizarArchive::open(path, None) {
        Ok(arc) if !arc.header().encryption_mode.is_encrypted() => return Ok(arc),
        Ok(_) => {
            // ContentOnly archive requires password for search
        }
        Err(MizarError::PasswordRequired) => {}
        Err(e) => return Err(Some(e)),
    }
    for pw in passwords {
        if pw.is_empty() {
            continue;
        }
        if let Ok(arc) = MizarArchive::open(path, Some(pw.as_str())) {
            return Ok(arc);
        }
    }
    Err(None) // Locked (no matching password)
}

/// Searches across multiple `.mzf / .mzb / .mzx` archives (including split volumes) in parallel
/// using each archive's embedded inverted index (plain text + Word / Excel / PPT / PDF).
pub fn search_multiple_archives(
    targets: &[PathBuf],
    query: &str,
    opts: &MultiSearchOptions,
) -> Result<MultiSearchReport, MizarError> {
    if query.is_empty() {
        return Err(MizarError::InvalidInput("搜索关键词不能为空".into()));
    }
    // Validate regex upfront once so invalid regex returns immediate clean error
    if opts.regex {
        regex::RegexBuilder::new(query)
            .case_insensitive(opts.case_insensitive)
            .build()?;
    }

    let start = Instant::now();
    let archives = discover_mizar_archives(targets, opts.recursive);
    let archives_discovered = archives.len();

    let per_archive_limit = opts.max_matches.map(|m| m.min(500));
    let search_opts = SearchOptions {
        regex: opts.regex,
        case_insensitive: opts.case_insensitive,
        max_matches: per_archive_limit,
    };

    let outcomes: Vec<SingleArchiveOutcome> = archives
        .par_iter()
        .map(|arc_path| match open_for_multi_search(arc_path, &opts.passwords) {
            Ok(arc) => match arc.search(query, &search_opts) {
                Ok(rep) => {
                    let archive_name = arc_path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("archive")
                        .to_string();
                    let hits = rep
                        .hits
                        .into_iter()
                        .map(|h| MultiArchiveHit {
                            archive_path: arc_path.clone(),
                            archive_name: archive_name.clone(),
                            path: h.path,
                            line_number: h.line_number,
                            line_text: h.line_text,
                        })
                        .collect();
                    SingleArchiveOutcome::Searched {
                        hits,
                        candidate_chunks: rep.candidate_chunks,
                        total_chunks: rep.total_chunks,
                    }
                }
                Err(MizarError::PasswordRequired) => SingleArchiveOutcome::Locked,
                Err(_) => SingleArchiveOutcome::Failed,
            },
            Err(None) => SingleArchiveOutcome::Locked,
            Err(Some(_)) => SingleArchiveOutcome::Failed,
        })
        .collect();

    let mut archives_searched = 0usize;
    let mut archives_matched = 0usize;
    let mut archives_skipped_locked = 0usize;
    let mut archives_failed = 0usize;
    let mut candidate_chunks = 0usize;
    let mut total_chunks = 0usize;
    let mut all_hits = Vec::new();
    let global_cap = opts.max_matches.unwrap_or(usize::MAX);

    for oc in outcomes {
        match oc {
            SingleArchiveOutcome::Searched {
                hits,
                candidate_chunks: cc,
                total_chunks: tc,
            } => {
                archives_searched += 1;
                candidate_chunks += cc;
                total_chunks += tc;
                if !hits.is_empty() {
                    archives_matched += 1;
                    for h in hits {
                        if all_hits.len() < global_cap {
                            all_hits.push(h);
                        }
                    }
                }
            }
            SingleArchiveOutcome::Locked => archives_skipped_locked += 1,
            SingleArchiveOutcome::Failed => archives_failed += 1,
        }
    }

    Ok(MultiSearchReport {
        archives_discovered,
        archives_searched,
        archives_matched,
        archives_skipped_locked,
        archives_failed,
        candidate_chunks,
        total_chunks,
        elapsed_ms: start.elapsed().as_millis(),
        hits: all_hits,
    })
}
