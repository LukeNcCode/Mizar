/* Mizar GUI — state.js */
export const tauri = window.__TAURI__;
export const invoke = tauri.core.invoke;
export const listen = tauri.event.listen;
export const i18n = window.MizarI18n;
export const t = (key, params) => i18n.t(key, params);

export const RECENT_KEY = 'mizar_recent_archives_v1';
export const THEME_KEY = 'mizar_theme_v1';

export const state = {
  theme: localStorage.getItem(THEME_KEY) === 'dark' ? 'dark' : 'light',
  version: '0.2.3',
  previewPaneEnabled: false,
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
  sortBy: 'name', // 'name' | 'size' | 'type'
  sortDir: 'asc', // 'asc' | 'desc'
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
  if (code === 'zip') return t('tier.legacy', { format: 'ZIP' });
  if (code === '7z') return t('tier.legacy', { format: '7-Zip' });
  if (code === 'rar') return t('tier.legacy', { format: 'RAR' });
  if (code === 'tar') return t('tier.legacy', { format: 'TAR' });
  if (code === 'tar.gz') return t('tier.legacy', { format: 'TAR.GZ' });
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

export function loadRecent() {
  try {
    const raw = localStorage.getItem(RECENT_KEY);
    const arr = JSON.parse(raw || '[]');
    return Array.isArray(arr) ? arr.slice(0, 8) : [];
  } catch {
    return [];
  }
}

export function recordRecent(arc) {
  if (!arc || !arc.path) return;
  const entry = {
    path: arc.path,
    name: arc.name,
    size: arc.archive_size,
    tier: arc.tier_ext || arc.tier,
    isRemote: !!arc.is_remote,
  };
  state.recent = [entry, ...state.recent.filter((x) => x.path !== arc.path)].slice(0, 8);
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
  if (state.sortBy === 'size') {
    dirs.sort((a, b) => ((a.itemCount - b.itemCount) * dirMul) || cmpName(a.name, b.name));
    directFiles.sort((a, b) => (((a.entry.size || 0) - (b.entry.size || 0)) * dirMul) || cmpName(a.name, b.name));
  } else if (state.sortBy === 'type') {
    dirs.sort((a, b) => cmpName(a.name, b.name) * dirMul);
    directFiles.sort((a, b) => {
      const ta = formatFileKind(a.entry.file_kind);
      const tb = formatFileKind(b.entry.file_kind);
      return (cmpName(ta, tb) * dirMul) || cmpName(a.name, b.name);
    });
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
  const subdirCounts = new Map();
  const directFiles = [];
  for (const f of files) {
    if (!f.path.startsWith(prefix)) continue;
    const rest = f.path.slice(prefix.length);
    const slash = rest.indexOf('/');
    if (slash >= 0) {
      const dname = rest.slice(0, slash);
      subdirCounts.set(dname, (subdirCounts.get(dname) || 0) + 1);
    } else {
      directFiles.push({ kind: 'file', name: rest, entry: f });
    }
  }
  const dirs = Array.from(subdirCounts.keys()).map((name) => ({
    kind: 'folder',
    name,
    fullPath: `${prefix}${name}`,
    itemCount: subdirCounts.get(name),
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
  for (const suf of ['.tar.gz', '.tgz', '.mzf', '.mzb', '.mzx', '.zip', '.7z', '.rar', '.tar']) {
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
  const low = clean.toLowerCase();
  for (const suf of ['.tar.gz', '.tgz', '.mzf', '.mzb', '.mzx', '.zip', '.7z', '.tar']) {
    if (low.endsWith(suf) && clean.length > suf.length) {
      clean = clean.slice(0, clean.length - suf.length);
      break;
    }
  }
  return joinWinPath(destDir, clean ? `${clean}${ext}` : '');
}

