/* Mizar GUI — state.js */
export const tauri = window.__TAURI__;
export const invoke = tauri.core.invoke;
export const listen = tauri.event.listen;
export const i18n = window.MizarI18n;
export const t = (key, params) => i18n.t(key, params);

export const RECENT_KEY = 'mizar_recent_archives_v1';
export const THEME_KEY = 'mizar_theme_v1';
export const THEME_MODE_KEY = 'mizar_theme_mode_v1';
export const COLS_KEY = 'mizar_table_cols_v1';

export const DEFAULT_SHELL_MENU = {
  enable_preview_pane: true,
  enable_pack_menu: true,
  hide_pack_on_archive: true,
  enable_extract_menu: true,
  pack_to: true,
  pack_fast: true,
  pack_balanced: true,
  pack_extreme: true,
  pack_zip: true,
  pack_7z: true,
  pack_targz: true,
  pack_dialog: true,
  extract_smart: true,
  extract_here: true,
  extract_folder: true,
  extract_to: true,
  convert_to: true,
  convert_mzb: true,
  convert_mzx: true,
  open_gui: true,
};

export function resolveThemeMode(mode) {
  if (mode === 'dark') return 'dark';
  if (mode === 'light') return 'light';
  try {
    if (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) {
      return 'dark';
    }
  } catch {}
  return 'light';
}

function loadInitialThemeMode() {
  try {
    const m = localStorage.getItem(THEME_MODE_KEY);
    if (m === 'system' || m === 'light' || m === 'dark') return m;
    const legacy = localStorage.getItem(THEME_KEY);
    if (legacy === 'dark' || legacy === 'light') return legacy;
  } catch {}
  return 'system';
}

export const DEFAULT_VISIBLE_COLS = {
  size: true,
  compressed: true,
  mtime: true,
  type: true,
  crc: false,
  comment: false,
  extra: false,
};

export function loadVisibleCols() {
  try {
    const raw = localStorage.getItem(COLS_KEY);
    if (!raw) return { ...DEFAULT_VISIBLE_COLS };
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object') return { ...DEFAULT_VISIBLE_COLS };
    const out = { ...DEFAULT_VISIBLE_COLS };
    for (const k of Object.keys(DEFAULT_VISIBLE_COLS)) {
      if (typeof parsed[k] === 'boolean') out[k] = parsed[k];
    }
    return out;
  } catch {
    return { ...DEFAULT_VISIBLE_COLS };
  }
}

export function saveVisibleCols() {
  try {
    localStorage.setItem(COLS_KEY, JSON.stringify(state.visibleCols));
  } catch {}
}

const initialThemeMode = loadInitialThemeMode();

export const state = {
  themeMode: initialThemeMode, // 'system' | 'light' | 'dark'
  theme: resolveThemeMode(initialThemeMode), // resolved 'light' | 'dark'
  version: '0.2.4',
  previewPaneEnabled: false,
  shellMenu: { ...DEFAULT_SHELL_MENU },
  rememberPasswords: true,
  smartExtractInGui: true,
  savedPasswordCount: 0,
  autoCheckUpdates: true,
  updateMirror: 'auto',
  customUpdateMirror: '',
  skippedUpdateVersion: null,
  installMode: 'windows_setup',
  updatePresets: [],
  updateInfo: null,
  updateProbeResults: null,
  updateRecommendedMirror: null,
  updateChecking: false,
  mirrorProbing: false,
  updateCheckSeq: 0,
  updateDownloading: false,
  updateCancelling: false,
  updateRestarting: false,
  updateProgress: null,
  sidebarOpen: true,
  inspectorOpen: true,
  busy: false,

  archive: null, // ArchivePayload
  mountedDrive: null, // MountInfoDto | null
  curDir: '',
  expandedDirs: new Set(['']),
  selected: new Set(),
  focusedKey: null,
  selectionAnchorKey: null,
  sortBy: 'name', // 'name' | 'size' | 'compressed' | 'mtime' | 'type' | 'crc' | 'comment' | 'extra'
  sortDir: 'asc', // 'asc' | 'desc'
  visibleCols: loadVisibleCols(),
  draggingOut: false,

  // Search
  searchQuery: '',
  searchContent: true,
  searchRegex: false,
  searchIcase: true,
  searchReport: null,

  // Status bar
  statusText: '',
  statusKind: 'normal', // 'normal' | 'success' | 'error'
  statusIsReady: true,

  // Active modal: null | { type, ... }
  modal: null,
  progress: null,
  recent: loadRecent(),
  contextMenuSession: false,
  compactMode: false,
  platform: 'windows',
  supportsShellIntegration: true,
  supportsVirtualMount: true,
  supportsDragOut: true,
  supportsSecretStorage: true,
};

/* ---------------- Utilities ---------------- */

export function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function formatBytes(n) {
  const num = Number(n) || 0;
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let v = num;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return i === 0 ? `${Math.round(v)} B` : `${v.toFixed(2)} ${units[i]}`;
}

export function formatExactBytes(n) {
  return `${(Number(n) || 0).toLocaleString()} B`;
}

export function formatUnixDateTime(ts, withSeconds = false) {
  const sec = Number(ts);
  if (!Number.isFinite(sec) || sec <= 0) return '—';
  const d = new Date(sec * 1000);
  if (Number.isNaN(d.getTime())) return '—';
  const pad = (v) => String(v).padStart(2, '0');
  const base = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  return withSeconds ? `${base}:${pad(d.getSeconds())}` : base;
}

export function formatDateTime(entry, withSeconds = false) {
  if (!entry) return '—';
  if (entry.mtime_local) {
    const s = String(entry.mtime_local);
    return withSeconds ? s : (s.length >= 16 ? s.slice(0, 16) : s);
  }
  return formatUnixDateTime(entry.mtime, withSeconds);
}

export function formatCompressedSize(entry) {
  if (!entry || entry.compressed_size == null) return '—';
  const base = formatBytes(entry.compressed_size);
  return entry.compressed_is_solid ? `~${base}` : base;
}

export function formatRatioPct(rawSize, packedSize) {
  if (packedSize == null) return null;
  const raw = Number(rawSize) || 0;
  const packed = Number(packedSize) || 0;
  if (raw <= 0) return packed === 0 ? '0.0%' : null;
  return `${((packed / raw) * 100).toFixed(1)}%`;
}

export function getChecksumFull(entry) {
  if (!entry) return '';
  return String(entry.checksum || entry.crc32 || '');
}

export function formatChecksumShort(entry) {
  const h = getChecksumFull(entry);
  if (!h) return '—';
  return h.length <= 12 ? h : `${h.slice(0, 12)}…`;
}

export function parseErr(e) {
  if (!e) return { code: 'ERROR', message: t('common.unknownError') };
  if (typeof e === 'string') return { code: 'ERROR', message: e };
  if (typeof e === 'object' && 'message' in e) {
    return { code: e.code || 'ERROR', message: String(e.message) };
  }
  return { code: 'ERROR', message: String(e) };
}

export function formatTier(obj) {
  if (!obj) return '';
  const code = obj.tier_code || '';
  if (code === 'fast') return t('tier.fast');
  if (code === 'balanced') return t('tier.balanced');
  if (code === 'extreme') return t('tier.extreme');
  if (obj.kind === 'legacy' && obj.tier_ext) {
    return t('tier.legacy', { format: obj.tier_ext });
  }
  if (code === 'zip') return t('tier.legacy', { format: 'ZIP' });
  if (code === '7z') return t('tier.legacy', { format: '7-Zip' });
  if (code === 'rar') return t('tier.legacy', { format: 'RAR' });
  if (code === 'tar') return t('tier.legacy', { format: 'TAR' });
  if (code === 'tar.gz') return t('tier.legacy', { format: 'TAR.GZ' });
  if (code === 'tar.xz') return t('tier.legacy', { format: 'TAR.XZ' });
  if (code === 'tar.zst') return t('tier.legacy', { format: 'TAR.ZST' });
  return obj.tier || code;
}

export function formatEncryption(obj) {
  if (!obj) return '';
  const mode = obj.encryption_mode || '';
  if (mode === 'none') return t('enc.none');
  if (mode === 'content') return t('enc.content');
  if (mode === 'stealth') return t('enc.stealth');
  if (mode === 'multi') return t('enc.multi');
  if (mode === 'legacy_unlocked') return t('enc.legacyUnlocked');
  if (mode === 'legacy') return t('enc.legacy');
  return obj.encryption || mode;
}

export function formatFileKind(kind) {
  const k = kind || 'binary';
  return t(`fileKind.${k}`);
}

export function syncWindowTitle() {
  const arc = state.archive;
  let title = t('app.name');
  if (arc) {
    if (arc.kind === 'legacy') {
      title = t('app.title.legacy', { name: arc.name, format: arc.tier_ext || formatTier(arc) });
    } else if (arc.is_remote) {
      title = arc.access_label
        ? t('app.title.remoteKey', { name: arc.name, key: arc.access_label })
        : t('app.title.remote', { name: arc.name });
    } else {
      title = arc.access_label
        ? t('app.title.mizarKey', { name: arc.name, key: arc.access_label })
        : t('app.title.mizar', { name: arc.name });
    }
  }
  document.title = title;
  invoke('set_window_title', { title }).catch(() => {});
}

export function sanitizeRecentPath(rawPath, isRemote) {
  const s = String(rawPath || '').trim();
  if (!s) return '';
  const looksRemote = !!isRemote || /^https?:\/\//i.test(s);
  if (!looksRemote) return s;
  try {
    const u = new URL(s);
    u.username = '';
    u.password = '';
    u.hash = '';
    const sensitive = /(token|auth|key|sig|secret|pass|pwd|cred|jwt|session|sas|sign)/i;
    for (const k of Array.from(u.searchParams.keys())) {
      if (sensitive.test(k)) u.searchParams.delete(k);
    }
    return u.toString();
  } catch {
    // Fail closed for malformed remote URLs so embedded credentials/tokens are never persisted.
    return '';
  }
}

export function loadRecent() {
  try {
    const raw = localStorage.getItem(RECENT_KEY);
    const arr = JSON.parse(raw || '[]');
    if (!Array.isArray(arr)) return [];
    let changed = false;
    const cleaned = arr.slice(0, 8).map((x) => {
      if (!x || typeof x !== 'object') {
        changed = true;
        return null;
      }
      const safe = sanitizeRecentPath(x.path, !!x.isRemote);
      if (safe !== x.path) changed = true;
      return safe ? { ...x, path: safe } : null;
    }).filter(Boolean);
    if (changed) {
      try { localStorage.setItem(RECENT_KEY, JSON.stringify(cleaned)); } catch {}
    }
    return cleaned;
  } catch {
    return [];
  }
}

export function recordRecent(arc) {
  if (!arc || !arc.path) return;
  const safePath = sanitizeRecentPath(arc.path, !!arc.is_remote);
  if (!safePath) return;
  const entry = {
    path: safePath,
    name: arc.name,
    size: arc.archive_size,
    tier: arc.tier_ext || arc.tier,
    isRemote: !!arc.is_remote,
  };
  state.recent = [entry, ...state.recent.filter((x) => x.path !== safePath)].slice(0, 8);
  try {
    localStorage.setItem(RECENT_KEY, JSON.stringify(state.recent));
  } catch {}
}


/* ---------------- Data Projections ---------------- */

export function buildDirHierarchy(files) {
  const counts = new Map();
  const childrenMap = new Map();
  counts.set('', files.length);
  childrenMap.set('', new Set());
  for (const f of files) {
    const parts = f.path.split('/');
    let parent = '';
    for (let i = 0; i < parts.length - 1; i++) {
      const acc = parent ? `${parent}/${parts[i]}` : parts[i];
      counts.set(acc, (counts.get(acc) || 0) + 1);
      if (!childrenMap.has(parent)) childrenMap.set(parent, new Set());
      childrenMap.get(parent).add(acc);
      if (!childrenMap.has(acc)) childrenMap.set(acc, new Set());
      parent = acc;
    }
  }
  return { counts, childrenMap };
}

export function computeDirTree(files) {
  const { counts, childrenMap } = buildDirHierarchy(files);
  const result = [];
  function walk(path, depth) {
    const kids = Array.from(childrenMap.get(path) || []).sort((a, b) => a.localeCompare(b));
    const hasChildren = kids.length > 0;
    const isExpanded = state.expandedDirs.has(path);
    result.push({
      path,
      name: path === '' ? t('sidebar.allFiles') : path.split('/').pop(),
      depth,
      count: counts.get(path) || 0,
      hasChildren,
      isExpanded,
    });
    if (hasChildren && isExpanded) {
      for (const k of kids) {
        walk(k, depth + 1);
      }
    }
  }
  walk('', 0);
  return { nodes: result, childrenMap };
}

export function ensureAncestorsExpanded(dir) {
  state.expandedDirs.add('');
  if (!dir) return;
  const parts = dir.split('/');
  let acc = '';
  for (let i = 0; i < parts.length - 1; i++) {
    acc = acc ? `${acc}/${parts[i]}` : parts[i];
    state.expandedDirs.add(acc);
  }
}

export function rowKey(r) {
  return r.kind === 'folder' ? r.fullPath : r.entry.path;
}

export function sortVisibleRows(dirs, directFiles) {
  const dirMul = state.sortDir === 'desc' ? -1 : 1;
  const cmpName = (a, b) => a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' });
  const cmpOptNum = (a, b) => {
    const aNull = a == null || !Number.isFinite(a);
    const bNull = b == null || !Number.isFinite(b);
    if (aNull && bNull) return 0;
    if (aNull) return 1;
    if (bNull) return -1;
    return (a - b) * dirMul;
  };
  const cmpOptText = (a, b) => {
    const sa = String(a || '');
    const sb = String(b || '');
    if (!sa && !sb) return 0;
    if (!sa) return 1;
    if (!sb) return -1;
    return cmpName(sa, sb) * dirMul;
  };

  if (state.sortBy === 'size') {
    dirs.sort((a, b) => (((a.totalSize || 0) - (b.totalSize || 0)) * dirMul) || cmpName(a.name, b.name));
    directFiles.sort((a, b) => (((a.entry.size || 0) - (b.entry.size || 0)) * dirMul) || cmpName(a.name, b.name));
  } else if (state.sortBy === 'compressed') {
    dirs.sort((a, b) => cmpOptNum(a.totalCompressed, b.totalCompressed) || cmpName(a.name, b.name));
    directFiles.sort((a, b) => cmpOptNum(a.entry.compressed_size, b.entry.compressed_size) || cmpName(a.name, b.name));
  } else if (state.sortBy === 'mtime') {
    dirs.sort((a, b) => cmpOptNum(a.latestMtime > 0 ? a.latestMtime : null, b.latestMtime > 0 ? b.latestMtime : null) || cmpName(a.name, b.name));
    directFiles.sort((a, b) => cmpOptNum(a.entry.mtime > 0 ? a.entry.mtime : null, b.entry.mtime > 0 ? b.entry.mtime : null) || cmpName(a.name, b.name));
  } else if (state.sortBy === 'type') {
    dirs.sort((a, b) => cmpName(a.name, b.name) * dirMul);
    directFiles.sort((a, b) => {
      const ta = formatFileKind(a.entry.file_kind);
      const tb = formatFileKind(b.entry.file_kind);
      return (cmpName(ta, tb) * dirMul) || cmpName(a.name, b.name);
    });
  } else if (state.sortBy === 'crc') {
    dirs.sort((a, b) => cmpName(a.name, b.name));
    directFiles.sort((a, b) => cmpOptText(getChecksumFull(a.entry), getChecksumFull(b.entry)) || cmpName(a.name, b.name));
  } else if (state.sortBy === 'comment') {
    dirs.sort((a, b) => cmpName(a.name, b.name));
    directFiles.sort((a, b) => cmpOptText(a.entry.comment, b.entry.comment) || cmpName(a.name, b.name));
  } else if (state.sortBy === 'extra') {
    dirs.sort((a, b) => cmpName(a.name, b.name));
    directFiles.sort((a, b) => cmpOptText(a.entry.extra_info, b.entry.extra_info) || cmpName(a.name, b.name));
  } else {
    dirs.sort((a, b) => cmpName(a.name, b.name) * dirMul);
    directFiles.sort((a, b) => cmpName(a.name, b.name) * dirMul);
  }
}

export function computeVisibleRows() {
  if (!state.archive) return [];
  const files = state.archive.files || [];
  const filterQ = !state.searchContent ? state.searchQuery.trim().toLowerCase() : '';
  if (filterQ) {
    const matched = files
      .filter((f) => f.path.toLowerCase().includes(filterQ))
      .map((f) => ({ kind: 'file', name: f.path, entry: f }));
    sortVisibleRows([], matched);
    return matched;
  }
  const prefix = state.curDir ? `${state.curDir}/` : '';
  const subdirAgg = new Map();
  const directFiles = [];
  for (const f of files) {
    if (!f.path.startsWith(prefix)) continue;
    const rest = f.path.slice(prefix.length);
    const slash = rest.indexOf('/');
    if (slash >= 0) {
      const dname = rest.slice(0, slash);
      let agg = subdirAgg.get(dname);
      if (!agg) {
        agg = { count: 0, totalSize: 0, totalCompressed: 0, hasUnknownCompressed: false, hasSolid: false, latestMtime: 0 };
        subdirAgg.set(dname, agg);
      }
      agg.count += 1;
      agg.totalSize += Number(f.size) || 0;
      if (f.compressed_size == null) {
        agg.hasUnknownCompressed = true;
      } else {
        agg.totalCompressed += Number(f.compressed_size) || 0;
      }
      if (f.compressed_is_solid) agg.hasSolid = true;
      const mt = Number(f.mtime) || 0;
      if (mt > agg.latestMtime) agg.latestMtime = mt;
    } else {
      directFiles.push({ kind: 'file', name: rest, entry: f });
    }
  }
  const dirs = Array.from(subdirAgg.entries()).map(([name, agg]) => ({
    kind: 'folder',
    name,
    fullPath: `${prefix}${name}`,
    itemCount: agg.count,
    totalSize: agg.totalSize,
    totalCompressed: agg.hasUnknownCompressed ? null : agg.totalCompressed,
    hasSolid: agg.hasSolid,
    latestMtime: agg.latestMtime,
  }));
  sortVisibleRows(dirs, directFiles);
  return [...dirs, ...directFiles];
}


export function applyCompactMode(enabled, width, height) {
  state.compactMode = !!enabled;
  document.body.classList.toggle('compact-mode', state.compactMode);
  if (state.compactMode) {
    invoke('set_window_mode', { mode: 'compact', width: width || 460, height: height || 215 }).catch(() => {});
  } else {
    invoke('set_window_mode', { mode: 'full' }).catch(() => {});
  }
}

export function currentSiblingImages() {
  return computeVisibleRows()
    .filter((r) => r.kind === 'file' && r.entry.file_kind === 'image')
    .map((r) => r.entry.path);
}

export function isSecurityAlertError(err) {
  if (!err || !err.code) return false;
  return (
    err.code === 'ZIP_BOMB' ||
    err.code === 'INVALID_ARCHIVE' ||
    err.code === 'SECURITY_BLOCK' ||
    err.code === 'INTEGRITY_FAILED'
  );
}


export function calcSavedPct(st) {
  if (!st || !st.total_size) return '0.00';
  const pct = Math.max(0, Math.min(100, (1 - st.bytes_downloaded / st.total_size) * 100));
  return pct.toFixed(2);
}


export function stripArchiveStemJs(name) {
  let s = String(name || '').trim();
  const low = s.toLowerCase();
  for (const suf of [
    '.tar.gz', '.tar.xz', '.tar.zst', '.tgz', '.txz', '.tzst',
    '.mzf', '.mzb', '.mzx', '.zip', '.7z', '.rar', '.tar',
    '.apk', '.apks', '.aab', '.jar', '.war', '.ear', '.ipa',
    '.xpi', '.epub', '.cbz', '.cbr', '.whl', '.nupkg', '.vsix', '.crx',
  ]) {
    if (low.endsWith(suf) && s.length > suf.length) {
      s = s.slice(0, s.length - suf.length);
      break;
    }
  }
  return s || 'archive';
}


export function joinWinPath(dir, name) {
  const d = (dir || '').trim().replace(/[\\/]+$/, '');
  const sep = (d.includes('/') || state.platform !== 'windows') && !d.includes('\\') ? '/' : '\\';
  if (!d) return name || '';
  if (!name) return d;
  return `${d}${sep}${name}`;
}

export function packFormatExt(fmt) {
  if (fmt === 'fast') return '.mzf';
  if (fmt === 'balanced') return '.mzb';
  if (fmt === 'extreme') return '.mzx';
  if (fmt === 'zip') return '.zip';
  if (fmt === '7z') return '.7z';
  if (fmt === 'targz') return '.tar.gz';
  return '.mzb';
}

export function buildPackToOutputPath(destDir, rawName, fmt) {
  const ext = packFormatExt(fmt);
  let clean = (rawName || '').trim();
  if (!clean) return '';
  const low = clean.toLowerCase();
  for (const suf of ['.tar.gz', '.tgz', '.mzf', '.mzb', '.mzx', '.zip', '.7z', '.tar']) {
    if (low.endsWith(suf) && clean.length > suf.length) {
      clean = clean.slice(0, clean.length - suf.length);
      break;
    }
  }
  clean = clean.trim();
  return clean ? joinWinPath(destDir, `${clean}${ext}`) : '';
}

