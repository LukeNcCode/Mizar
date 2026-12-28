mod archive;
pub mod doc_extract;
mod extract;
mod io_utils;
pub mod legacy;
pub mod mount;
pub mod multi_search;
mod pack;
pub mod rekey;
#[cfg(feature = "remote")]
pub mod remote;
#[cfg(feature = "remote")]
pub mod updater;
pub(crate) mod sevenz_writer;
mod snapshot;
mod types;
pub mod volumes;

pub use archive::MizarArchive;
pub use doc_extract::{
    detect_rich_doc, extract_document_text, is_image_file, is_native_office_or_pdf,
    is_rich_document, RichDocKind, MAX_RICH_DOC_BYTES,
};
pub use io_utils::ArchiveReader;
pub(crate) use io_utils::{
    atomic_rename_new_file, atomic_replace_file, compute_root_hash, decode_section,
    read_slice_checked, write_section, ExtractRollbackGuard, FileArchiveReader,
};
pub use mount::{
    list_free_drive_letters, mount_archive_drive, sweep_stale_mounts, MountInfo, MountedDrive,
};
pub use multi_search::{
    discover_mizar_archives, search_multiple_archives, MultiArchiveHit, MultiSearchOptions,
    MultiSearchReport,
};
pub use pack::{
    pack_path, pack_paths, pack_paths_with_progress, pack_virtual_entries_with_progress,
};
pub(crate) use pack::{normalize_scope_rule, scope_rule_matches};
pub use rekey::{
    add_multi_scope_key, add_multi_scope_key_by_domains, change_archive_password_with_progress,
    list_multi_scope_keys, reset_multi_scope_key_password, revoke_multi_scope_key,
    CompartmentOverview, KeyRingOverview, RekeyStats,
};
#[cfg(feature = "remote")]
pub use remote::{is_http_url, HttpArchiveReader, RemoteAuth, RemoteOptions};
pub use snapshot::{
    append_paths, append_paths_with_progress, compact_archive, compact_archive_with_progress,
    remove_paths, remove_paths_with_progress,
};
pub use types::{
    AccessScopeInfo, AppendStats, CompactStats, DiffEntry, DiffKind, ExtractOptions, ExtractStats,
    MizarError, PackOptions, PackStats, ProgressCallback, ProgressEvent, RemoteStats, RemoveStats,
    ScopeKeySpec, SearchHit, SearchOptions, SearchReport, SnapshotSummary, VerifyReport,
    VirtualInputFile,
};
pub use volumes::{
    discover_volume_parts, is_first_split_volume_path, is_split_volume_path,
    merge_archive_volumes_with_progress, parse_split_volume_path, parse_volume_size,
    split_archive_volumes_with_progress, MergeStats, SplitStats, SplitVolumeArchiveReader,
    MIN_SPLIT_VOLUME_BYTES,
};
