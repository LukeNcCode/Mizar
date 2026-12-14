# Search, Mount & Volumes

## Zero-Extract Full-Text Search

By default, Mizar embeds a compressed inverted index inside each archive (can be disabled in the pack dialog or via `--no-index`):

- **Content & Filename Modes**: Toggle between full-text content search and filename search in the toolbar, with optional regex (`.*`) and case sensitivity (`Aa`).
- **Document Text Extraction**: Beyond plain text and source code, Mizar extracts text from `.docx`, `.xlsx`, `.pptx`, and `.pdf` in memory so documents are searchable without extraction.
- **Parallel Multi-Archive Search**: Click **Multi-Search** in the left sidebar to scan multiple folders or archives concurrently; locked encrypted archives are skipped cleanly with a summary count.

## Windows Read-Only Virtual Drive Mount

Open any Mizar archive (local, split-volume, encrypted, MultiScope, or remote HTTP) and click **Mount** in the right inspector to expose it as a read-only Windows drive letter (such as `M:\`):

- Built on Windows native Cloud Files API (CFAPI)—no Dokan, WinFsp, kernel drivers, or admin privileges required.
- Any Windows application (Explorer, code editors, media players, PDF viewers) can read files directly from the mounted drive with on-demand streaming decryption and decompression.
- Click **Unmount** in Mizar or exit the app to cleanly remove the virtual drive.

## Split Volumes & Zero-Merge Reading

For storage services or drives with per-file size limits, enable splitting when packing or use **Split** on an existing archive:

- **Naming**: Supports modern naming `archive.part001.mzb`, `archive.part002.mzb` (preserving the Mizar extension and icon on every part) as well as classic `archive.mzb.001`, `.002`.
- **Zero-Merge Access**: Open any part (typically part 1) to browse, search, selectively extract, or mount directly without merging parts into a giant temporary file.
- **Merge**: Use **Merge Volumes** whenever you need a single archive file for in-place append, password change, or compaction.

## Incremental Snapshots & Compaction

Local single-file archives (non-remote, non-split, non-MultiScope) support crash-safe append-only updates without recompressing existing data:

- **Append / Remove**: Add new files or delete existing paths as a new snapshot at the end of the archive.
- **History & Diff**: Click **History** in the right panel to inspect snapshots, diff added/modified/removed files between versions, or switch to an earlier snapshot to browse and restore old files.
- **Compact**: Run **Compact** from the History dialog to reclaim disk space occupied by removed files and superseded snapshots.
