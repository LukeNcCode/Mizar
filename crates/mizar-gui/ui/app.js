/* Mizar 开阳星 — Windows 11 Fluent 2 Interactive Frontend (Zero-Bundler ES) */
(() => {
  'use strict';

  const tauri = window.__TAURI__;
  const invoke = tauri.core.invoke;
  const listen = tauri.event.listen;

  const RECENT_KEY = 'mizar_recent_archives_v1';
  const THEME_KEY = 'mizar_theme_v1';

  const state = {
    theme: localStorage.getItem(THEME_KEY) === 'dark' ? 'dark' : 'light',
    version: '0.2.0',
    previewPaneEnabled: false,
    sidebarOpen: true,
    busy: false,

    archive: null, // ArchivePayload
    mountedDrive: null, // MountInfoDto | null
    curDir: '',
    expandedDirs: new Set(['']),
    selected: new Set(),
    focusedKey: null,

    // Search
    searchQuery: '',
    searchContent: true,
    searchRegex: false,
    searchIcase: true,
    searchReport: null,

    // Status bar
    statusText: '就绪 · 支持 .mzf / .mzb / .mzx 以及 .zip / .7z / .tar.gz（拖入窗口即可打开或新建压缩）',
    statusKind: 'normal', // 'normal' | 'success' | 'error'

    // Active modal: null | { type, ... }
    modal: null,
    progress: null,
    recent: loadRecent(),
  };

  /* ---------------- Utilities ---------------- */

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatBytes(n) {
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

  function parseErr(e) {
    if (!e) return { code: 'ERROR', message: '未知错误' };
    if (typeof e === 'string') return { code: 'ERROR', message: e };
    if (typeof e === 'object' && 'message' in e) {
      return { code: e.code || 'ERROR', message: String(e.message) };
    }
    return { code: 'ERROR', message: String(e) };
  }

  function loadRecent() {
    try {
      const raw = localStorage.getItem(RECENT_KEY);
      const arr = JSON.parse(raw || '[]');
      return Array.isArray(arr) ? arr.slice(0, 8) : [];
    } catch {
      return [];
    }
  }

  function recordRecent(arc) {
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

  function setStatus(text, kind = 'normal') {
    state.statusText = text;
    state.statusKind = kind;
    renderStatus();
  }

  /* ---------------- Fluent SVG Icons ---------------- */

  const IC = {
    extract: (s = 15) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><path d="M10 3v9m0 0l-3.2-3.2M10 12l3.2-3.2"/><path d="M3.5 13.5v1.8A1.7 1.7 0 005.2 17h9.6a1.7 1.7 0 001.7-1.7v-1.8"/></svg>`,
    newPack: (s = 15) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M4.5 4.5h4.2l1.6 1.8h5.2A1.5 1.5 0 0117 7.8v7.2a1.5 1.5 0 01-1.5 1.5h-11A1.5 1.5 0 013 15V6a1.5 1.5 0 011.5-1.5z"/><path d="M10 9v4.5M7.75 11.25h4.5"/></svg>`,
    open: (s = 15) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6.5A1.5 1.5 0 014.5 5h3.8l1.6 1.7h5.6A1.5 1.5 0 0117 8.2v1.3H4.6l-1.6 5V6.5z"/><path d="M4.6 9.5H17l-1.5 5.4a1.2 1.2 0 01-1.16.9H4.1a1 1 0 01-.96-1.28L4.6 9.5z"/></svg>`,
    append: (s = 15) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M5.5 3.5h6l3.5 3.5v9.5a1 1 0 01-1 1h-8.5a1 1 0 01-1-1v-12a1 1 0 011-1z"/><path d="M11.5 3.5V7H15"/><path d="M10 10.5v4M8 12.5h4"/></svg>`,
    trash: (s = 15) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M4 6h12M8 6V4.5A1 1 0 019 3.5h2a1 1 0 011 1V6m2.5 0l-.7 9.8a1.5 1.5 0 01-1.5 1.4H7.7a1.5 1.5 0 01-1.5-1.4L5.5 6"/></svg>`,
    history: (s = 15) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M3.5 10a6.5 6.5 0 101.6-4.3"/><path d="M3.5 3.8v2.8h2.8"/><path d="M10 6.5V10l2.4 1.6"/></svg>`,
    shield: (s = 15) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M10 3l5.5 2.2v4.6c0 3.4-2.3 5.8-5.5 7.2-3.2-1.4-5.5-3.8-5.5-7.2V5.2L10 3z"/><path d="M7.6 10.2l1.6 1.6 3.3-3.4"/></svg>`,
    info: (s = 15) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="10" cy="10" r="6.8"/><path d="M10 9.2v4.2M10 6.6h.01"/></svg>`,
    convert: (s = 15) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7.5h11.5m0 0L12.5 4.5m3 3l-3 3"/><path d="M16 12.5H4.5m0 0l3 3m-3-3l3-3"/></svg>`,
    search: (s = 14) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="9" cy="9" r="5.5"/><path d="M13.2 13.2L16.8 16.8"/></svg>`,
    up: (s = 15) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M10 15.5V4.8m0 0L5.8 9m4.2-4.2L14.2 9"/></svg>`,
    sidebar: (s = 15) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="14" height="12" rx="2"/><path d="M7.5 4v12"/></svg>`,
    sun: (s = 15) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"><circle cx="10" cy="10" r="3.4"/><path d="M10 2.8v1.6M10 15.6v1.6M2.8 10h1.6M15.6 10h1.6M4.9 4.9l1.1 1.1M14 14l1.1 1.1M15.1 4.9L14 6M6 14l-1.1 1.1"/></svg>`,
    moon: (s = 15) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M15.8 12.2A6.2 6.2 0 017.8 4.2a6.4 6.4 0 108 8z"/></svg>`,
    ext: (s = 14) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M11 4h5v5M16 4l-6.5 6.5M14 11.5V15a1.5 1.5 0 01-1.5 1.5H5A1.5 1.5 0 013.5 15V7.5A1.5 1.5 0 015 6h3.5"/></svg>`,
    eye: (s = 14) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M2.5 10s2.8-5 7.5-5 7.5 5 7.5 5-2.8 5-7.5 5-7.5-5-7.5-5z"/><circle cx="10" cy="10" r="2.2"/></svg>`,
    key: (s = 15) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="7" cy="10" r="3.4"/><path d="M10.4 10h6.6M14.5 10v2.6M16.8 10v2"/></svg>`,
    globe: (s = 15) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="10" cy="10" r="6.8"/><ellipse cx="10" cy="10" rx="3.1" ry="6.8"/><path d="M3.4 10h13.2M4.8 6.4h10.4M4.8 13.6h10.4"/></svg>`,
    check: () => `<svg width="10" height="10" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M2.2 6.3l2.4 2.4 5.2-5.4"/></svg>`,
    logo: (s = 38) => `<svg width="${s}" height="${s}" viewBox="0 0 24 24" fill="none"><rect x="2" y="2" width="20" height="20" rx="5.5" fill="#0F4C81"/><path d="M12 5.2L13.7 10.3L18.8 12L13.7 13.7L12 18.8L10.3 13.7L5.2 12L10.3 10.3L12 5.2Z" fill="#E8F4FD"/><circle cx="16.8" cy="7.2" r="1.35" fill="#7CC4FA"/></svg>`,
    chevDown: (s = 11) => `<svg width="${s}" height="${s}" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M3 4.5L6 7.5L9 4.5"/></svg>`,
    chevRight: (s = 11) => `<svg width="${s}" height="${s}" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M4.5 3L7.5 6L4.5 9"/></svg>`,
    drive: (s = 15) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4.5" width="14" height="11" rx="2"/><path d="M3 11.5h14"/><circle cx="14" cy="13.5" r="0.8" fill="currentColor" stroke="none"/></svg>`,
    multiSearch: (s = 15) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6a1.5 1.5 0 011.5-1.5h3.6l1.5 1.6h5.9A1.5 1.5 0 0117 7.6v2.2"/><path d="M3 6v8.5A1.5 1.5 0 004.5 16h4.2"/><circle cx="13.5" cy="13" r="2.7"/><path d="M15.6 15.1L17.5 17"/></svg>`,
    split: (s = 15) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3.5" y="3.5" width="13" height="3.6" rx="1"/><rect x="3.5" y="8.2" width="13" height="3.6" rx="1"/><rect x="3.5" y="12.9" width="13" height="3.6" rx="1"/></svg>`,
    more: (s = 15) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="currentColor"><circle cx="5" cy="10" r="1.4"/><circle cx="10" cy="10" r="1.4"/><circle cx="15" cy="10" r="1.4"/></svg>`,
  };

  function fileIcon(kind, sz = 18) {
    const dark = state.theme === 'dark';
    if (kind === 'folder') {
      return `<svg width="${sz}" height="${sz}" viewBox="0 0 24 24" fill="none" style="flex-shrink:0">
        <path d="M3 6.5A2.5 2.5 0 015.5 4h3.9c.7 0 1.35.33 1.77.89l.96 1.28c.28.37.72.58 1.18.58h5.19A2.5 2.5 0 0121 9.25v8.25A2.5 2.5 0 0118.5 20h-13A2.5 2.5 0 013 17.5v-11z" fill="#EBBF4B"/>
        <path d="M3 9.5A2 2 0 015 7.5h14a2 2 0 012 2v8a2.5 2.5 0 01-2.5 2.5h-13A2.5 2.5 0 013 17.5v-8z" fill="#FAD978"/>
      </svg>`;
    }
    const badges = {
      word: { bg: '#185ABD', t: 'W', fs: 8.4 },
      excel: { bg: '#107C41', t: 'X', fs: 8.4 },
      ppt: { bg: '#C43E1C', t: 'P', fs: 8.4 },
      pdf: { bg: '#D13438', t: 'PDF', fs: 5.5 },
      doc: { bg: '#2B579A', t: 'DOC', fs: 5.2 },
    };
    if (badges[kind]) {
      const b = badges[kind];
      return `<svg width="${sz}" height="${sz}" viewBox="0 0 24 24" fill="none" style="flex-shrink:0">
        <path d="M6 3.5A1.5 1.5 0 017.5 2h6.8L19.5 7.2V20.5A1.5 1.5 0 0118 22H7.5A1.5 1.5 0 016 20.5v-17z" fill="${dark ? '#353535' : '#FFFFFF'}" stroke="${dark ? '#525252' : '#D0D5DC'}" stroke-width="1.2"/>
        <path d="M14.3 2v4.2a1 1 0 001 1h4.2" stroke="${dark ? '#525252' : '#D0D5DC'}" stroke-width="1.2"/>
        <rect x="2.8" y="9.5" width="12.8" height="9" rx="2" fill="${b.bg}"/>
        <text x="9.2" y="16" text-anchor="middle" fill="#FFFFFF" font-size="${b.fs}" font-weight="700" font-family="Segoe UI, sans-serif">${b.t}</text>
      </svg>`;
    }
    if (kind === 'image') {
      return `<svg width="${sz}" height="${sz}" viewBox="0 0 24 24" fill="none" style="flex-shrink:0">
        <rect x="3" y="4" width="18" height="16" rx="2.5" fill="${dark ? '#20384A' : '#E5F2FD'}" stroke="#2B88D8" stroke-width="1.3"/>
        <circle cx="8.5" cy="9.5" r="1.8" fill="#4BA3E3"/>
        <path d="M4.5 17.5l4.8-4.8 3.2 3.2 2.8-2.8 4.2 4.4" stroke="#1E74C0" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>`;
    }
    if (kind === 'text') {
      return `<svg width="${sz}" height="${sz}" viewBox="0 0 24 24" fill="none" style="flex-shrink:0">
        <path d="M6 3.5A1.5 1.5 0 017.5 2h6.8L19.5 7.2V20.5A1.5 1.5 0 0118 22H7.5A1.5 1.5 0 016 20.5v-17z" fill="${dark ? '#353535' : '#FFFFFF'}" stroke="${dark ? '#555555' : '#C8CDD3'}" stroke-width="1.2"/>
        <path d="M9 11h7M9 14.5h7M9 18h4.5" stroke="${dark ? '#A8A8A8' : '#78828E'}" stroke-width="1.3" stroke-linecap="round"/>
      </svg>`;
    }
    return `<svg width="${sz}" height="${sz}" viewBox="0 0 24 24" fill="none" style="flex-shrink:0">
      <path d="M6 3.5A1.5 1.5 0 017.5 2h6.8L19.5 7.2V20.5A1.5 1.5 0 0118 22H7.5A1.5 1.5 0 016 20.5v-17z" fill="${dark ? '#313131' : '#F8F9FA'}" stroke="${dark ? '#4F4F4F' : '#C8CDD3'}" stroke-width="1.2"/>
      <rect x="8.8" y="10.5" width="6.4" height="6.4" rx="1.4" stroke="${dark ? '#999' : '#7A838E'}" stroke-width="1.3"/>
    </svg>`;
  }

  /* ---------------- Theme Sync ---------------- */

  async function applyTheme(theme) {
    state.theme = theme;
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem(THEME_KEY, theme);
    } catch {}
    try {
      await invoke('set_window_theme', { dark: theme === 'dark' });
    } catch {}
    renderAll();
  }

  /* ---------------- Data Projections ---------------- */

  function buildDirHierarchy(files) {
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

  function computeDirTree(files) {
    const { counts, childrenMap } = buildDirHierarchy(files);
    const result = [];
    function walk(path, depth) {
      const kids = Array.from(childrenMap.get(path) || []).sort((a, b) => a.localeCompare(b));
      const hasChildren = kids.length > 0;
      const isExpanded = state.expandedDirs.has(path);
      result.push({
        path,
        name: path === '' ? '全部文件' : path.split('/').pop(),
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

  function ensureAncestorsExpanded(dir) {
    state.expandedDirs.add('');
    if (!dir) return;
    const parts = dir.split('/');
    let acc = '';
    for (let i = 0; i < parts.length - 1; i++) {
      acc = acc ? `${acc}/${parts[i]}` : parts[i];
      state.expandedDirs.add(acc);
    }
  }

  function computeVisibleRows() {
    if (!state.archive) return [];
    const files = state.archive.files || [];
    const filterQ = !state.searchContent ? state.searchQuery.trim().toLowerCase() : '';
    if (filterQ) {
      return files
        .filter((f) => f.path.toLowerCase().includes(filterQ))
        .map((f) => ({ kind: 'file', name: f.path, entry: f }));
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
    const dirs = Array.from(subdirCounts.keys())
      .sort((a, b) => a.localeCompare(b))
      .map((name) => ({
        kind: 'folder',
        name,
        fullPath: `${prefix}${name}`,
        itemCount: subdirCounts.get(name),
      }));
    directFiles.sort((a, b) => a.name.localeCompare(b.name));
    return [...dirs, ...directFiles];
  }

  function currentSiblingImages() {
    return computeVisibleRows()
      .filter((r) => r.kind === 'file' && r.entry.file_kind === 'image')
      .map((r) => r.entry.path);
  }

  /* ---------------- Core Backend Actions ---------------- */

  async function doOpenArchive(path, password = null) {
    if (!path) return;
    state.busy = true;
    setStatus(`正在打开 ${path}...`, 'normal');
    renderCommandBar();
    try {
      const arc = await invoke('open_archive', { path, password });
      state.archive = arc;
      state.mountedDrive = null;
      state.curDir = '';
      state.expandedDirs = new Set(['']);
      state.selected.clear();
      state.focusedKey = null;
      state.searchQuery = '';
      state.searchReport = null;
      if (arc.kind === 'legacy') {
        state.searchContent = false;
      } else {
        state.searchContent = true;
      }
      if (state.modal && state.modal.type === 'password') {
        state.modal = null;
      }
      recordRecent(arc);
      const snapTag = arc.total_snapshots > 1 ? ` · ${arc.total_snapshots} 个历史快照` : '';
      const volTag = arc.volume_count > 1 ? ` · ${arc.volume_count} 卷免合并直读` : '';
      const keyTag = arc.is_multi_scope && arc.access_label ? ` · 钥匙: ${arc.access_label}` : '';
      setStatus(
        arc.kind === 'legacy'
          ? `已打开传统 ${arc.tier} 归档 ${arc.name}（${arc.files.length} 个文件）· 可安全解压或一键转为 Mizar 开启全文秒搜`
          : `已打开 ${arc.name}（${arc.files.length} 个文件 · ${arc.tier}${volTag}${snapTag}${keyTag}）`,
        'success'
      );
    } catch (e) {
      const err = parseErr(e);
      if (err.code === 'PASSWORD_REQUIRED' || err.code === 'WRONG_PASSWORD') {
        openPasswordModal({
          mode: 'open',
          targetPath: path,
          errorMsg: err.message,
        });
      }
      setStatus(err.message, 'error');
    } finally {
      state.busy = false;
      renderAll();
    }
  }

  function calcSavedPct(st) {
    if (!st || !st.total_size) return '0.00';
    const pct = Math.max(0, Math.min(100, (1 - st.bytes_downloaded / st.total_size) * 100));
    return pct.toFixed(2);
  }

  async function refreshRemoteStats() {
    if (!state.archive || !state.archive.is_remote) return;
    try {
      const st = await invoke('get_remote_stats');
      if (st && state.archive) {
        state.archive.remote_stats = st;
      }
    } catch {}
  }

  async function doOpenRemote(opts) {
    const url = (opts && opts.url || '').trim();
    if (!url) return;
    state.busy = true;
    setStatus(`正在通过 HTTP Range 连接网络归档 ${url}...`, 'normal');
    renderCommandBar();
    try {
      const arc = await invoke('open_remote_archive', {
        req: {
          url,
          password: opts.password || null,
          http_user: opts.httpUser || null,
          http_pass: opts.httpPass || null,
          http_token: opts.httpToken || null,
          proxy: opts.proxy || null,
          reuse_session_auth: !!opts.reuseSessionAuth,
        },
      });
      state.archive = arc;
      state.mountedDrive = null;
      state.curDir = '';
      state.expandedDirs = new Set(['']);
      state.selected.clear();
      state.focusedKey = null;
      state.searchQuery = '';
      state.searchReport = null;
      state.searchContent = true;
      if (state.modal && (state.modal.type === 'remote' || state.modal.type === 'password')) {
        state.modal = null;
      }
      recordRecent(arc);
      const st = arc.remote_stats;
      const netTag = st
        ? ` · 仅下载 ${formatBytes(st.bytes_downloaded)} / ${formatBytes(st.total_size)}（节省 ${calcSavedPct(st)}%）`
        : '';
      const keyTag = arc.is_multi_scope && arc.access_label ? ` · 钥匙: ${arc.access_label}` : '';
      setStatus(`已连接网络归档 ${arc.name}（${arc.files.length} 个文件${keyTag}${netTag}）`, 'success');
    } catch (e) {
      const err = parseErr(e);
      if (err.code === 'PASSWORD_REQUIRED' || err.code === 'WRONG_PASSWORD') {
        openPasswordModal({
          mode: 'open_remote',
          targetPath: url,
          errorMsg: err.message,
        });
      } else if (state.modal && state.modal.type === 'remote') {
        state.modal.errorMsg = err.message;
      } else {
        openRemoteModal(url, err.message);
      }
      setStatus(err.message, 'error');
    } finally {
      state.busy = false;
      renderAll();
    }
  }

  async function doPickAndOpen() {
    const picked = await invoke('pick_open_archive');
    if (picked) {
      await doOpenArchive(picked, null);
    }
  }

  async function doExtract(selectedOnly = false) {
    if (!state.archive || state.busy) return;
    const selectedPaths = selectedOnly ? Array.from(state.selected) : [];
    state.busy = true;
    showProgressModal(selectedPaths.length > 0 ? `正在提取已选 ${selectedPaths.length} 项` : '正在并行解压全部文件');
    try {
      const res = await invoke('extract_archive', {
        req: {
          dest_dir: null,
          selected_paths: selectedPaths,
          quick_archive: null,
          quick_to_subfolder: null,
          password: null,
        },
      });
      await refreshRemoteStats();
      setStatus(
        `解压成功：${res.files_extracted} 个文件（${formatBytes(res.bytes_extracted)}）→ ${res.dest_dir}（耗时 ${res.elapsed_ms} ms）`,
        'success'
      );
    } catch (e) {
      const err = parseErr(e);
      if (err.code === 'CANCELLED') {
        setStatus('已取消解压', 'normal');
      } else if (err.code === 'PASSWORD_REQUIRED' || err.code === 'WRONG_PASSWORD') {
        openPasswordModal({
          mode: state.archive.is_remote ? 'open_remote' : 'open',
          targetPath: state.archive.path,
          errorMsg: '此归档文件内容已加密，请先解锁后再解压',
        });
        setStatus(err.message, 'error');
      } else {
        setStatus(`解压失败：${err.message}`, 'error');
      }
    } finally {
      state.busy = false;
      hideProgressModal();
      renderAll();
    }
  }

  async function doQuickExtract(archivePath, toSubfolder, password = null) {
    state.busy = true;
    showProgressModal(toSubfolder ? '快捷解压到文件夹' : '快捷解压到当前位置');
    try {
      const res = await invoke('extract_archive', {
        req: {
          dest_dir: null,
          selected_paths: [],
          quick_archive: archivePath,
          quick_to_subfolder: toSubfolder,
          password,
        },
      });
      if (state.modal && state.modal.type === 'password') state.modal = null;
      setStatus(
        `快捷解压完成：${res.files_extracted} 个文件（${formatBytes(res.bytes_extracted)}）→ ${res.dest_dir}（${res.elapsed_ms} ms）`,
        'success'
      );
    } catch (e) {
      const err = parseErr(e);
      if (err.code === 'PASSWORD_REQUIRED' || err.code === 'WRONG_PASSWORD') {
        openPasswordModal({
          mode: 'quick_extract',
          targetPath: archivePath,
          toSubfolder,
          errorMsg: err.message,
        });
      }
      setStatus(err.message, 'error');
    } finally {
      state.busy = false;
      hideProgressModal();
      renderAll();
    }
  }

  async function doQuickPack(tier, targetPath) {
    state.busy = true;
    showProgressModal(`右键快捷压缩 — ${tier}`);
    try {
      const stats = await invoke('quick_pack', { tier, target: targetPath });
      const ratio = stats.raw_bytes > 0 ? ((stats.archive_bytes / stats.raw_bytes) * 100).toFixed(1) : '100.0';
      setStatus(
        `快捷压缩完成：${stats.output_path}（${formatBytes(stats.raw_bytes)} → ${formatBytes(stats.archive_bytes)}，${ratio}% · ${stats.elapsed_ms} ms）`,
        'success'
      );
      await doOpenArchive(stats.output_path, null);
    } catch (e) {
      setStatus(`快捷压缩失败：${parseErr(e).message}`, 'error');
    } finally {
      state.busy = false;
      hideProgressModal();
      renderAll();
    }
  }

  async function doQuickPackLegacy(format, targetPath) {
    state.busy = true;
    showProgressModal(`右键快捷压缩 — 传统 ${format.toUpperCase()}`);
    try {
      const stats = await invoke('quick_pack_legacy', { format, target: targetPath });
      const ratio = stats.raw_bytes > 0 ? ((stats.archive_bytes / stats.raw_bytes) * 100).toFixed(1) : '100.0';
      const msg = `传统格式打包完成：${stats.output_path}（${formatBytes(stats.raw_bytes)} → ${formatBytes(stats.archive_bytes)}，${ratio}% · ${stats.elapsed_ms} ms）`;
      await doOpenArchive(stats.output_path, null);
      setStatus(msg, 'success');
    } catch (e) {
      setStatus(`传统格式打包失败：${parseErr(e).message}`, 'error');
    } finally {
      state.busy = false;
      hideProgressModal();
      renderAll();
    }
  }

  async function doConvertLegacy(tier, inputPath = null) {
    if (state.busy) return;
    state.busy = true;
    showProgressModal(`零临时文件流式转换 — ${tier}`);
    try {
      const stats = await invoke('convert_legacy', { tier, inputPath });
      const ratio = stats.raw_bytes > 0 ? ((stats.archive_bytes / stats.raw_bytes) * 100).toFixed(1) : '100.0';
      const msg = `零落盘转换成功：${stats.output_path}（${formatBytes(stats.raw_bytes)} → ${formatBytes(stats.archive_bytes)}，${ratio}% · ${stats.elapsed_ms} ms）`;
      await doOpenArchive(stats.output_path, null);
      setStatus(msg, 'success');
    } catch (e) {
      setStatus(`转换失败：${parseErr(e).message}`, 'error');
    } finally {
      state.busy = false;
      hideProgressModal();
      renderAll();
    }
  }

  async function doExtractSingle(archivePath) {
    if (state.busy) return;
    state.busy = true;
    setStatus(`正在单文件秒抽 ${archivePath}...`, 'normal');
    try {
      const saved = await invoke('extract_single_file', { archivePath });
      await refreshRemoteStats();
      setStatus(`单文件秒抽成功 → ${saved}`, 'success');
    } catch (e) {
      const err = parseErr(e);
      if (err.code === 'CANCELLED') {
        setStatus('已取消提取', 'normal');
      } else if (err.code === 'PASSWORD_REQUIRED') {
        openPasswordModal({ mode: state.archive.is_remote ? 'open_remote' : 'open', targetPath: state.archive.path, errorMsg: err.message });
      } else {
        setStatus(`提取失败：${err.message}`, 'error');
      }
    } finally {
      state.busy = false;
      renderAll();
    }
  }

  async function doAppend(asFolder) {
    if (!state.archive || state.archive.kind !== 'mizar' || state.busy) return;
    let inputs = [];
    if (asFolder) {
      const folder = await invoke('pick_pack_folder');
      if (folder) inputs = [folder];
    } else {
      inputs = await invoke('pick_pack_files');
    }
    if (!inputs || inputs.length === 0) return;

    state.busy = true;
    showProgressModal('正在尾部增量追加');
    try {
      const st = await invoke('append_files', { inputs });
      const msg = `增量快照 v${st.new_version} 提交成功（新增 ${st.files_added} / 修改 ${st.files_modified} / 未变免重压 ${st.files_unchanged} · 追加 ${formatBytes(st.bytes_appended)} · ${st.elapsed_ms} ms）`;
      await reloadCurrentArchive();
      setStatus(msg, 'success');
    } catch (e) {
      const err = parseErr(e);
      if (err.code === 'PASSWORD_REQUIRED') {
        openPasswordModal({ mode: 'open', targetPath: state.archive.path, errorMsg: '此归档已加密，请先输入密码解锁后再增量追加' });
      }
      setStatus(`增量追加失败：${err.message}`, 'error');
    } finally {
      state.busy = false;
      hideProgressModal();
      renderAll();
    }
  }

  async function doRemoveSelected(explicitTargets = null) {
    if (!state.archive || state.archive.kind !== 'mizar' || state.busy) return;
    const targets = explicitTargets || Array.from(state.selected);
    if (targets.length === 0) return;

    state.busy = true;
    showProgressModal('正在零重压移除所选条目');
    try {
      const st = await invoke('remove_selected', { targets });
      state.selected.clear();
      const msg = `增量移除成功（快照 v${st.new_version} · 已移除 ${st.files_removed} 个文件 · 剩余 ${st.files_remaining} 个 · ${st.elapsed_ms} ms）`;
      await reloadCurrentArchive();
      setStatus(msg, 'success');
    } catch (e) {
      const err = parseErr(e);
      if (err.code === 'PASSWORD_REQUIRED') {
        openPasswordModal({ mode: 'open', targetPath: state.archive.path, errorMsg: '此归档已加密，请先输入密码解锁后再移除文件' });
      }
      setStatus(`增量移除失败：${err.message}`, 'error');
    } finally {
      state.busy = false;
      hideProgressModal();
      renderAll();
    }
  }

  async function reloadCurrentArchive() {
    if (!state.archive) return;
    state.archive = await invoke('reload_archive');
    state.searchReport = null;
  }

  async function doVerify() {
    if (!state.archive || state.archive.kind !== 'mizar' || state.busy) return;
    state.busy = true;
    setStatus('正在逐块验证 BLAKE3 与 AEAD 完整性...', 'normal');
    renderCommandBar();
    try {
      const r = await invoke('verify_archive');
      await refreshRemoteStats();
      setStatus(
        `校验全部通过：${r.chunks_checked} 块与 ${r.files_checked} 个文件 100% 完整无篡改（${r.tier} · ${r.encryption} · ${r.elapsed_ms} ms）`,
        'success'
      );
    } catch (e) {
      const err = parseErr(e);
      if (err.code === 'PASSWORD_REQUIRED') {
        openPasswordModal({ mode: state.archive.is_remote ? 'open_remote' : 'open', targetPath: state.archive.path, errorMsg: '请输入密码解锁后进行全量完整性校验' });
      }
      setStatus(`校验警报：${err.message}`, 'error');
    } finally {
      state.busy = false;
      renderAll();
    }
  }

  async function doSearch() {
    if (!state.archive || state.busy) return;
    const q = state.searchQuery.trim();
    if (!q) {
      state.searchReport = null;
      renderWorkspace();
      return;
    }
    if (!state.searchContent || state.archive.kind !== 'mizar') {
      state.searchReport = null;
      renderWorkspace();
      return;
    }
    state.busy = true;
    setStatus(`正在免解压全文检索「${q}」...`, 'normal');
    try {
      const rep = await invoke('search_archive', {
        query: q,
        regex: state.searchRegex,
        caseInsensitive: state.searchIcase,
      });
      state.searchReport = rep;
      await refreshRemoteStats();
      const ms = (rep.elapsed_us / 1000).toFixed(2);
      const mode = rep.used_index ? '索引剪枝' : '全量扫描';
      setStatus(
        `搜索「${q}」命中 ${rep.hits.length} 处 · 仅扫描 ${rep.candidate_chunks}/${rep.total_chunks} 块（${mode}）· ${ms} ms`,
        'success'
      );
    } catch (e) {
      const err = parseErr(e);
      if (err.code === 'PASSWORD_REQUIRED') {
        openPasswordModal({ mode: state.archive.is_remote ? 'open_remote' : 'open', targetPath: state.archive.path, errorMsg: '此归档已加密，请先输入密码解锁后再搜索' });
      }
      setStatus(`搜索失败：${err.message}`, 'error');
    } finally {
      state.busy = false;
      renderAll();
    }
  }

  async function doOpenNative(archivePath) {
    if (state.busy) return;
    state.busy = true;
    setStatus(`正在调用本机默认软件打开 ${archivePath}...`, 'normal');
    try {
      await invoke('open_native', { archivePath });
      await refreshRemoteStats();
      setStatus(`已调用本机软件打开 ${archivePath}（退出 Mizar 时自动清理临时沙箱）`, 'success');
    } catch (e) {
      const err = parseErr(e);
      if (err.code === 'PASSWORD_REQUIRED') {
        openPasswordModal({ mode: state.archive.is_remote ? 'open_remote' : 'open', targetPath: state.archive.path, errorMsg: '此归档已加密，请先输入密码解锁后再打开' });
      }
      setStatus(`调用本机软件打开失败：${err.message}`, 'error');
    } finally {
      state.busy = false;
      renderAll();
    }
  }

  async function doPreviewText(archivePath, highlightLine = null) {
    if (state.busy) return;
    state.busy = true;
    setStatus(`正在内存无痕读取 ${archivePath}...`, 'normal');
    try {
      const data = await invoke('preview_text', { archivePath, highlightLine });
      await refreshRemoteStats();
      state.modal = { type: 'text_preview', data };
      setStatus(`无痕预览：${archivePath}（纯内存读取零落盘）`, 'success');
    } catch (e) {
      const err = parseErr(e);
      if (err.code === 'PASSWORD_REQUIRED') {
        openPasswordModal({ mode: state.archive.is_remote ? 'open_remote' : 'open', targetPath: state.archive.path, errorMsg: '此归档已加密，请先输入密码解锁后再预览' });
      }
      setStatus(`预览失败：${err.message}`, 'error');
    } finally {
      state.busy = false;
      renderAll();
    }
  }

  async function doPreviewImage(archivePath, siblings = null) {
    if (state.busy) return;
    const sibs = siblings || currentSiblingImages();
    state.busy = true;
    setStatus(`正在内存无痕解码图片 ${archivePath}...`, 'normal');
    try {
      const data = await invoke('preview_image', { archivePath });
      await refreshRemoteStats();
      state.modal = { type: 'image_preview', data, siblings: sibs, zoom: 0 };
      setStatus(
        `无痕看图：${archivePath}（${data.width} × ${data.height} · ${formatBytes(data.file_bytes)} · 纯内存零落盘）`,
        'success'
      );
    } catch (e) {
      const err = parseErr(e);
      if (err.code === 'PASSWORD_REQUIRED') {
        openPasswordModal({ mode: state.archive.is_remote ? 'open_remote' : 'open', targetPath: state.archive.path, errorMsg: '此归档已加密，请先输入密码解锁后再看图' });
      }
      setStatus(`无痕看图失败：${err.message}`, 'error');
    } finally {
      state.busy = false;
      renderAll();
    }
  }

  async function doToggleShell() {
    try {
      const res = await invoke('toggle_preview_pane');
      state.previewPaneEnabled = res.enabled;
      setStatus(res.message, res.enabled ? 'success' : 'normal');
      renderCommandBar();
    } catch (e) {
      setStatus(`切换系统集成失败：${parseErr(e).message}`, 'error');
    }
  }

  async function openInfoModal() {
    if (!state.archive) return;
    try {
      const info = await invoke('get_archive_info');
      state.modal = { type: 'info', info };
      renderModal();
    } catch (e) {
      setStatus(parseErr(e).message, 'error');
    }
  }

  async function openHistoryModal() {
    if (!state.archive || state.archive.kind !== 'mizar') return;
    try {
      const res = await invoke('list_snapshots');
      const n = res.snapshots.length;
      const toVer = n;
      const fromVer = Math.max(1, n - 1);
      let diffs = [];
      if (n >= 2) {
        diffs = await invoke('diff_snapshots', { fromVer, toVer });
      }
      state.modal = {
        type: 'history',
        snapshots: res.snapshots,
        activeVersion: res.active_version,
        diffFrom: fromVer,
        diffTo: toVer,
        diffs,
        errorMsg: null,
      };
      renderModal();
    } catch (e) {
      setStatus(`读取历史快照失败：${parseErr(e).message}`, 'error');
    }
  }

  async function refreshPackScopeCandidates(m) {
    if (!m || m.type !== 'pack') return;
    try {
      const cands = m.inputs.length > 0
        ? await invoke('preview_pack_scope_candidates', { inputs: m.inputs })
        : [];
      m.scopeCandidates = Array.isArray(cands) ? cands : [];
      const validSet = new Set(m.scopeCandidates.map((c) => c.path));
      for (const sk of m.scopeKeys) {
        sk.selectedScopes = sk.selectedScopes.filter((s) => {
          const top = s.split('/')[0];
          return validSet.has(s) || validSet.has(top);
        });
      }
    } catch {
      m.scopeCandidates = [];
    }
  }

  async function openPackModal(initialInputs = []) {
    const m = {
      type: 'pack',
      inputs: [...initialInputs],
      outputPath: '',
      tier: 'balanced',
      splitPreset: '',
      splitCustom: '',
      enableEncrypt: false,
      encMode: 'stealth', // 'stealth' | 'content' | 'multi'
      kdfHigh: false,
      password: '',
      passwordConfirm: '',
      scopeCandidates: [],
      scopeKeys: [],
      buildIndex: true,
      errorMsg: null,
      lastCreated: null,
    };
    if (m.inputs.length > 0) {
      m.outputPath = await invoke('default_pack_output', {
        firstInput: m.inputs[0],
        tier: m.tier,
      });
      await refreshPackScopeCandidates(m);
    }
    state.modal = m;
    renderModal();
  }

  async function doMountDrive(driveLetter = null) {
    if (!state.archive || state.archive.kind !== 'mizar' || state.busy) return;
    state.busy = true;
    setStatus('正在挂载 Windows 原生免驱虚拟盘（只读按需解密）...', 'normal');
    renderCommandBar();
    try {
      const info = await invoke('mount_current_archive', { driveLetter });
      state.mountedDrive = info;
      if (state.modal && state.modal.type === 'mount_pick') state.modal = null;
      setStatus(
        `虚拟盘已挂载至 ${info.drive_root}（${info.file_count} 个文件 · 只读 · 硬盘零解压占用），已自动在资源管理器中打开`,
        'success'
      );
    } catch (e) {
      const err = parseErr(e);
      if (state.modal && state.modal.type === 'mount_pick') {
        state.modal.errorMsg = err.message;
      }
      setStatus(`挂载虚拟盘失败：${err.message}`, 'error');
    } finally {
      state.busy = false;
      renderAll();
    }
  }

  async function doUnmountDrive() {
    if (!state.mountedDrive || state.busy) return;
    const prevRoot = state.mountedDrive.drive_root;
    state.busy = true;
    setStatus(`正在安全卸载虚拟盘 ${prevRoot}...`, 'normal');
    renderCommandBar();
    try {
      await invoke('unmount_current_archive');
      state.mountedDrive = null;
      setStatus(`已安全卸载虚拟盘 ${prevRoot}（零残留）`, 'success');
    } catch (e) {
      setStatus(`卸载虚拟盘失败：${parseErr(e).message}`, 'error');
    } finally {
      state.busy = false;
      renderAll();
    }
  }

  async function doOpenMountedDrive() {
    if (!state.mountedDrive) return;
    try {
      await invoke('open_drive_in_explorer', { driveRoot: state.mountedDrive.drive_root });
    } catch (e) {
      setStatus(`打开虚拟盘失败：${parseErr(e).message}`, 'error');
    }
  }

  async function doMergeVolumes(explicitPartPath = null) {
    if (state.busy) return;
    state.busy = true;
    showProgressModal('正在合并分卷归档');
    try {
      const res = await invoke('merge_volume_archive', { partPath: explicitPartPath });
      const msg = `合卷成功：已将 ${res.parts_merged} 个分卷合并为 ${res.output_path}（${formatBytes(res.total_bytes)} · ${res.elapsed_ms} ms）`;
      await doOpenArchive(res.output_path, null);
      setStatus(msg, 'success');
    } catch (e) {
      const err = parseErr(e);
      if (err.code === 'CANCELLED') {
        setStatus('已取消合卷', 'normal');
      } else {
        setStatus(`合卷失败：${err.message}`, 'error');
      }
    } finally {
      state.busy = false;
      hideProgressModal();
      renderAll();
    }
  }

  function openMultiSearchModal() {
    const initialTargets = [];
    if (state.archive && !state.archive.is_remote && state.archive.path) {
      const idx = Math.max(state.archive.path.lastIndexOf('\\'), state.archive.path.lastIndexOf('/'));
      if (idx > 0) initialTargets.push(state.archive.path.slice(0, idx));
    }
    state.modal = {
      type: 'multi_search',
      targets: initialTargets,
      query: '',
      regex: false,
      icase: true,
      recursive: true,
      passwordsText: '',
      searching: false,
      report: null,
      errorMsg: null,
    };
    renderModal();
    setTimeout(() => document.getElementById('ms-query')?.focus(), 20);
  }

  async function openKeysModal() {
    if (!state.archive || state.archive.kind !== 'mizar' || !state.archive.is_encrypted) return;
    const arc = state.archive;
    const m = {
      type: 'keys',
      oldPw: '',
      newPw: '',
      newPw2: '',
      masterPwInput: '',
      overview: null,
      loadingOverview: false,
      resetSlotId: null,
      resetPw: '',
      addLabel: '',
      addPw: '',
      addSelectedDomains: [],
      errorMsg: null,
      okMsg: null,
    };
    state.modal = m;
    renderModal();

    if (arc.is_multi_scope && !arc.is_remote && (arc.volume_count || 1) <= 1 && arc.access_is_master) {
      m.loadingOverview = true;
      renderModal();
      try {
        m.overview = await invoke('list_archive_keys', { masterPassword: null });
      } catch (e) {
        m.errorMsg = parseErr(e).message;
      } finally {
        m.loadingOverview = false;
        if (state.modal === m) renderModal();
      }
    }
  }

  function openSplitModal() {
    if (!state.archive || state.archive.kind !== 'mizar') return;
    state.modal = {
      type: 'split',
      preset: '190M',
      custom: '',
      keepOriginal: true,
      result: null,
      errorMsg: null,
    };
    renderModal();
  }

  async function openMountPickModal() {
    if (!state.archive || state.archive.kind !== 'mizar') return;
    let drives = [];
    try {
      drives = await invoke('list_free_drives');
    } catch {}
    const preferred = drives.includes('M') ? 'M' : (drives[0] || '');
    state.modal = {
      type: 'mount_pick',
      drives,
      selected: preferred,
      errorMsg: drives.length === 0 ? '当前没有可用的空闲 Windows 盘符' : null,
    };
    renderModal();
  }

  function openRemoteModal(initialUrl = '', errorMsg = null) {
    state.modal = {
      type: 'remote',
      url: initialUrl || '',
      authMode: 'none', // 'none' | 'basic' | 'bearer'
      httpUser: '',
      httpPass: '',
      httpToken: '',
      password: '',
      proxy: '',
      errorMsg,
    };
    renderModal();
    setTimeout(() => {
      document.getElementById('rm-url')?.focus();
    }, 20);
  }

  function openPasswordModal(opts) {
    state.modal = {
      type: 'password',
      mode: opts.mode || 'open',
      title: opts.title || '输入密码解锁归档',
      hint: opts.hint || null,
      targetPath: opts.targetPath || '',
      toSubfolder: !!opts.toSubfolder,
      password: '',
      showPassword: false,
      errorMsg: opts.errorMsg || null,
    };
    renderModal();
    setTimeout(() => {
      const el = document.getElementById('pw-input');
      if (el) el.focus();
    }, 20);
  }

  function showProgressModal(title) {
    state.progress = {
      title,
      phase: '准备中',
      fraction: 0,
      done_bytes: 0,
      total_bytes: 0,
      detail: '正在初始化多线程引擎...',
      elapsed_ms: 0,
    };
    renderModal();
  }

  function hideProgressModal() {
    state.progress = null;
    renderModal();
  }

  /* ---------------- Rendering: Command Bar ---------------- */

  function renderCommandBar() {
    const el = document.getElementById('command-bar');
    const hasArc = !!state.archive;
    const isMizar = hasArc && state.archive.kind === 'mizar';
    const isLegacy = hasArc && state.archive.kind === 'legacy';
    const viewingLatest = isMizar && state.archive.viewing_latest;
    const selCount = state.selected.size;
    const busy = state.busy;

    const extractLabel = isLegacy || selCount === 0 ? '全部解压' : `提取已选 (${selCount})`;

    let leftHtml = '';
    if (!hasArc) {
      leftHtml = `
        <button class="btn-primary" id="cmd-new-pack" ${busy ? 'disabled' : ''}>${IC.newPack(15)}<span>新建压缩</span></button>
        <button class="btn-ghost" id="cmd-open" ${busy ? 'disabled' : ''}><span class="ic">${IC.open(15)}</span><span>打开归档</span></button>
        <button class="btn-ghost" id="cmd-open-remote" ${busy ? 'disabled' : ''} title="通过 HTTP / HTTPS / NAS / WebDAV 直链免全量下载直读与秒搜"><span class="ic">${IC.globe(15)}</span><span>网络归档</span></button>
        <button class="btn-ghost" id="cmd-multi-search" ${busy ? 'disabled' : ''} title="跨多个压缩包与目录并行全文秒搜（纯文本 / Office / PDF）"><span class="ic">${IC.multiSearch(15)}</span><span>跨包秒搜</span></button>
        <button class="btn-ghost" id="cmd-merge-vol" ${busy ? 'disabled' : ''} title="将分卷归档（.part001.mzb 或 .001）合并为单个压缩包"><span class="ic">${IC.split(15)}</span><span>合并分卷</span></button>
      `;
    } else if (isLegacy) {
      leftHtml = `
        <button class="btn-primary" id="cmd-extract" ${busy ? 'disabled' : ''}>${IC.extract(15)}<span>全部解压</span></button>
        <button class="btn-ghost" id="cmd-new-pack" ${busy ? 'disabled' : ''}><span class="ic">${IC.newPack(15)}</span><span>新建</span></button>
        <button class="btn-ghost" id="cmd-open" ${busy ? 'disabled' : ''}><span class="ic">${IC.open(15)}</span><span>打开</span></button>
        <button class="btn-ghost" id="cmd-open-remote" ${busy ? 'disabled' : ''} title="打开 HTTP / NAS / WebDAV 网络归档"><span class="ic">${IC.globe(15)}</span><span>网络归档</span></button>
        <button class="btn-ghost" id="cmd-multi-search" ${busy ? 'disabled' : ''} title="跨多个压缩包并行全文秒搜"><span class="ic">${IC.multiSearch(15)}</span><span>跨包秒搜</span></button>
        <span class="cmd-divider"></span>
        <button class="btn-ghost" id="cmd-conv-mzb" ${busy ? 'disabled' : ''} title="零临时文件流式转换为 Mizar 均衡归档并建立全文索引"><span class="ic">${IC.convert(15)}</span><span>转为 .mzb</span></button>
        <button class="btn-ghost" id="cmd-conv-mzx" ${busy ? 'disabled' : ''} title="零临时文件流式转换为 Mizar 极限压缩归档"><span class="ic">${IC.convert(15)}</span><span>转为 .mzx</span></button>
        <span class="cmd-divider"></span>
        <button class="btn-ghost" id="cmd-info" ${busy ? 'disabled' : ''}><span class="ic">${IC.info(15)}</span><span>属性</span></button>
      `;
    } else {
      const isMulti = !!state.archive.is_multi_scope;
      const isRemote = !!state.archive.is_remote;
      const isSplit = (state.archive.volume_count || 1) > 1;
      const isEncrypted = !!state.archive.is_encrypted;
      const canMutate = viewingLatest && !isMulti && !isRemote && !isSplit;
      const mutTip = isRemote
        ? '网络直读归档为只读视图，不支持原地修改'
        : isSplit
          ? '分卷归档暂不支持原地增量修改，请先合并为单包'
          : isMulti
            ? '多密码分权限归档暂不支持尾部增量修改'
            : '';
      const mountBtnHtml = state.mountedDrive
        ? `<button class="btn-ghost success-pill" id="cmd-mount-menu" ${busy ? 'disabled' : ''} title="点击在资源管理器打开或卸载虚拟盘"><span class="ic">${IC.drive(15)}</span><span>已挂载 ${esc(state.mountedDrive.drive_root)}</span>${IC.chevDown(11)}</button>`
        : `<button class="btn-ghost" id="cmd-mount" ${busy ? 'disabled' : ''} title="免驱动挂载为 Windows 只读虚拟盘（如 M:\\），硬盘零解压占用"><span class="ic">${IC.drive(15)}</span><span>挂载盘</span></button>`;
      const keyBtnHtml = isEncrypted
        ? (isMulti && isRemote
          ? `<button class="btn-ghost active-pill" id="cmd-switch-key" ${busy ? 'disabled' : ''} title="输入另一把钥匙密码切换当前权限视角"><span class="ic">${IC.key(15)}</span><span>切换钥匙</span></button>`
          : `<button class="btn-ghost ${isMulti ? 'active-pill' : ''}" id="cmd-keys" ${busy || isRemote ? 'disabled' : ''} title="${isRemote ? '网络直读归档不支持远程改密' : isMulti ? '切换钥匙、0.1 秒极速改密与管理员钥匙环增删重置' : '极速修改归档加密密码（免解压重压）'}"><span class="ic">${IC.key(15)}</span><span>${isMulti ? '钥匙管理' : '改密'}</span></button>`)
        : '';

      leftHtml = `
        <button class="btn-primary" id="cmd-extract" ${busy ? 'disabled' : ''}>${IC.extract(15)}<span>${esc(extractLabel)}</span></button>
        <button class="btn-ghost" id="cmd-new-pack" ${busy ? 'disabled' : ''}><span class="ic">${IC.newPack(15)}</span><span>新建</span></button>
        <button class="btn-ghost" id="cmd-open" ${busy ? 'disabled' : ''}><span class="ic">${IC.open(15)}</span><span>打开</span></button>
        <button class="btn-ghost" id="cmd-open-remote" ${busy ? 'disabled' : ''} title="打开 HTTP / NAS / WebDAV 网络归档"><span class="ic">${IC.globe(15)}</span><span>网络</span></button>
        <button class="btn-ghost" id="cmd-multi-search" ${busy ? 'disabled' : ''} title="跨多个压缩包与目录并行全文秒搜"><span class="ic">${IC.multiSearch(15)}</span><span>跨包搜</span></button>
        <span class="cmd-divider"></span>
        ${mountBtnHtml}
        ${keyBtnHtml}
        <button class="btn-ghost" id="cmd-append" ${busy || !canMutate ? 'disabled' : ''} title="${mutTip || '零重压向归档尾部追加文件或文件夹'}"><span class="ic">${IC.append(15)}</span><span>追加</span>${IC.chevDown(11)}</button>
        <button class="btn-ghost danger" id="cmd-remove" ${busy || !canMutate || selCount === 0 ? 'disabled' : ''} title="${mutTip || '零重压移除勾选条目，历史版本仍可回溯'}"><span class="ic">${IC.trash(15)}</span><span>${selCount > 0 ? `移除 (${selCount})` : '移除'}</span></button>
        <button class="btn-ghost" id="cmd-history" ${busy ? 'disabled' : ''} title="查看多版本快照、跨版本差异对比与整理瘦身"><span class="ic">${IC.history(15)}</span><span>历史</span></button>
        <button class="btn-ghost" id="cmd-tools" ${busy ? 'disabled' : ''} title="智能分卷 / 合并分卷 / 选择盘符挂载 / 校验 / 属性"><span class="ic">${IC.more(15)}</span><span>工具</span>${IC.chevDown(11)}</button>
      `;
    }

    const rightHtml = `
      <button class="btn-ghost" id="cmd-shell" title="一键开关 Windows 资源管理器右侧预览窗格（Alt+P）与右键菜单">
        <span class="shell-dot ${state.previewPaneEnabled ? 'on' : ''}"></span>
        <span>系统集成: ${state.previewPaneEnabled ? '开' : '关'}</span>
      </button>
      ${hasArc ? `<button class="btn-ghost btn-icon ${state.sidebarOpen ? 'active-pill' : ''}" id="cmd-sidebar" title="展开/收起左侧目录树"><span class="ic">${IC.sidebar(15)}</span></button>` : ''}
      <button class="btn-ghost btn-icon" id="cmd-theme" title="切换浅色 / 深色模式"><span class="ic">${state.theme === 'dark' ? IC.sun(15) : IC.moon(15)}</span></button>
    `;

    el.innerHTML = `<div class="cmd-group">${leftHtml}</div><div class="cmd-group">${rightHtml}</div>`;

    const bind = (id, fn) => {
      const b = document.getElementById(id);
      if (b) b.addEventListener('click', fn);
    };
    bind('cmd-new-pack', () => openPackModal([]));
    bind('cmd-open', () => doPickAndOpen());
    bind('cmd-open-remote', () => openRemoteModal(state.archive && state.archive.is_remote ? state.archive.path : ''));
    bind('cmd-multi-search', () => openMultiSearchModal());
    bind('cmd-merge-vol', () => doMergeVolumes(null));
    bind('cmd-mount', () => doMountDrive(null));
    bind('cmd-mount-menu', (ev) => {
      ev.stopPropagation();
      const menu = document.getElementById('context-menu');
      if (menu && !menu.classList.contains('hidden') && menu.dataset.owner === 'mount') {
        hideContextMenu();
      } else {
        showMountMenu(ev.currentTarget);
      }
    });
    bind('cmd-keys', () => openKeysModal());
    bind('cmd-switch-key', () => {
      if (!state.archive) return;
      openPasswordModal({
        mode: state.archive.is_remote ? 'open_remote' : 'open',
        title: '切换分权限钥匙',
        hint: '输入管理员主密码或其他部门的专属密码，即可立即切换查看对应的加密权限域。',
        targetPath: state.archive.path,
        errorMsg: null,
      });
    });
    bind('cmd-extract', () => doExtract(state.selected.size > 0 && isMizar));
    bind('cmd-conv-mzb', () => doConvertLegacy('balanced'));
    bind('cmd-conv-mzx', () => doConvertLegacy('extreme'));
    bind('cmd-append', (ev) => {
      ev.stopPropagation();
      const menu = document.getElementById('context-menu');
      if (menu && !menu.classList.contains('hidden') && menu.dataset.owner === 'append') {
        hideContextMenu();
      } else {
        showAppendMenu(ev.currentTarget);
      }
    });
    bind('cmd-remove', () => doRemoveSelected());
    bind('cmd-history', () => openHistoryModal());
    bind('cmd-tools', (ev) => {
      ev.stopPropagation();
      const menu = document.getElementById('context-menu');
      if (menu && !menu.classList.contains('hidden') && menu.dataset.owner === 'tools') {
        hideContextMenu();
      } else {
        showToolsMenu(ev.currentTarget);
      }
    });
    bind('cmd-verify', () => doVerify());
    bind('cmd-info', () => openInfoModal());
    bind('cmd-shell', () => doToggleShell());
    bind('cmd-sidebar', () => {
      state.sidebarOpen = !state.sidebarOpen;
      renderCommandBar();
      renderWorkspace();
    });
    bind('cmd-theme', () => applyTheme(state.theme === 'dark' ? 'light' : 'dark'));
  }

  /* ---------------- Rendering: Nav / Breadcrumb + Search ---------------- */

  function renderNavBar() {
    const el = document.getElementById('nav-bar');
    if (!state.archive) {
      el.classList.add('hidden');
      return;
    }
    el.classList.remove('hidden');

    const crumbs = state.curDir ? state.curDir.split('/') : [];
    const crumbHtml = [
      `<button class="crumb-btn ${crumbs.length === 0 ? 'current' : ''}" data-dir="">${esc(state.archive.name)}</button>`,
      ...crumbs.map((c, idx) => {
        const target = crumbs.slice(0, idx + 1).join('/');
        const cur = idx === crumbs.length - 1;
        return `<span class="crumb-sep">›</span><button class="crumb-btn ${cur ? 'current' : ''}" data-dir="${esc(target)}">${esc(c)}</button>`;
      }),
    ].join('');

    const isMizar = state.archive.kind === 'mizar';
    const placeholder = state.searchContent && isMizar
      ? '免解压搜正文（文本 / Word / PDF，回车秒搜）'
      : '按文件名实时筛选...';

    el.innerHTML = `
      <div class="nav-left">
        <button class="btn-ghost btn-icon" id="nav-up" ${!state.curDir ? 'disabled' : ''} title="返回上一级 (Backspace)">
          <span class="ic">${IC.up(15)}</span>
        </button>
        <div class="fluent-input breadcrumb-box" id="nav-crumbs">${crumbHtml}</div>
      </div>

      <div class="search-area">
        <div class="fluent-input search-box">
          <span style="color:var(--text-muted);display:inline-flex">${IC.search(14)}</span>
          <input type="text" id="search-input" value="${esc(state.searchQuery)}" placeholder="${esc(placeholder)}" autocomplete="off" />
          <button class="search-clear-btn ${state.searchQuery ? '' : 'hidden'}" id="search-clear" title="清空搜索">✕</button>
        </div>
        ${isMizar ? `
          <button class="btn-ghost btn-sm ${state.searchContent ? 'active-pill' : ''}" id="tog-content" title="切换免解压正文搜索 / 文件名筛选">搜正文</button>
          <button class="btn-ghost btn-sm mono ${state.searchRegex ? 'active-pill' : ''}" id="tog-regex" title="启用正则表达式匹配">.*</button>
          <button class="btn-ghost btn-sm ${!state.searchIcase ? 'active-pill' : ''}" id="tog-case" title="区分大小写">Aa</button>
        ` : ''}
      </div>
    `;

    document.getElementById('nav-up')?.addEventListener('click', goUpDir);
    el.querySelectorAll('.crumb-btn').forEach((btn) => {
      btn.addEventListener('click', () => enterDir(btn.dataset.dir || ''));
    });

    const input = document.getElementById('search-input');
    const clearBtn = document.getElementById('search-clear');
    input?.addEventListener('input', (ev) => {
      state.searchQuery = ev.target.value;
      clearBtn?.classList.toggle('hidden', !state.searchQuery);
      if (!state.searchQuery) {
        state.searchReport = null;
        renderWorkspace();
      } else if (!state.searchContent || !isMizar) {
        renderWorkspace();
      }
    });
    input?.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') {
        ev.preventDefault();
        doSearch();
      } else if (ev.key === 'Escape') {
        clearSearch();
      }
    });

    document.getElementById('search-clear')?.addEventListener('click', clearSearch);
    document.getElementById('tog-content')?.addEventListener('click', () => {
      state.searchContent = !state.searchContent;
      if (state.searchQuery.trim()) {
        doSearch();
      } else {
        renderNavBar();
        renderWorkspace();
      }
    });
    document.getElementById('tog-regex')?.addEventListener('click', () => {
      state.searchRegex = !state.searchRegex;
      renderNavBar();
      if (state.searchQuery.trim() && state.searchContent) doSearch();
    });
    document.getElementById('tog-case')?.addEventListener('click', () => {
      state.searchIcase = !state.searchIcase;
      renderNavBar();
      if (state.searchQuery.trim() && state.searchContent) doSearch();
    });
  }

  function enterDir(dir) {
    state.curDir = dir;
    ensureAncestorsExpanded(dir);
    state.selected.clear();
    state.searchReport = null;
    renderNavBar();
    renderCommandBar();
    renderWorkspace();
  }

  function goUpDir() {
    if (!state.curDir) return;
    const parts = state.curDir.split('/').filter(Boolean);
    parts.pop();
    enterDir(parts.join('/'));
  }

  function clearSearch() {
    state.searchQuery = '';
    state.searchReport = null;
    renderNavBar();
    renderWorkspace();
  }

  /* ---------------- Rendering: Main Workspace ---------------- */

  function renderWorkspace() {
    const ws = document.getElementById('workspace');
    if (!state.archive) {
      ws.innerHTML = renderWelcomeHtml();
      bindWelcomeEvents(ws);
      return;
    }

    const sidebarHtml = state.sidebarOpen ? renderSidebarHtml() : '';
    const mainHtml = state.searchContent && state.searchReport
      ? renderSearchResultsHtml()
      : renderFileTableHtml();

    ws.innerHTML = `${sidebarHtml}<section class="content-pane">${mainHtml}</section>`;
    bindWorkspaceEvents(ws);
  }

  function renderWelcomeHtml() {
    const recentHtml = state.recent.length > 0 ? `
      <div class="recent-panel">
        <div class="recent-head">
          <span>最近打开</span>
          <button class="btn-ghost btn-sm" id="welcome-clear-recent" style="height:22px;color:var(--text-muted)">清空</button>
        </div>
        <div>
          ${state.recent.map((r, i) => `
            <button class="recent-item" data-recent-idx="${i}">
              ${r.isRemote ? `<span style="color:var(--accent-fg);display:inline-flex">${IC.globe(18)}</span>` : fileIcon('folder', 18)}
              <div class="recent-meta">
                <div class="recent-name">${esc(r.name)}${r.isRemote ? ' <span style="font-size:11px;color:var(--accent-fg);font-weight:500">· 网络</span>' : ''}</div>
                <div class="recent-path mono">${esc(r.path)}</div>
              </div>
              <span class="mono" style="font-size:12px;color:var(--text-muted)">${esc(formatBytes(r.size))}</span>
            </button>
          `).join('')}
        </div>
      </div>
    ` : '';

    return `
      <div class="welcome-view">
        <div class="welcome-logo">${IC.logo(38)}</div>
        <h1 class="welcome-title">Mizar 开阳星</h1>
        <p class="welcome-sub">支持 .mzf / .mzb / .mzx、智能分卷直读、.zip / .7z / .tar.gz 及 HTTP / NAS 免全量直读。<br/>将压缩包拖入窗口直接打开，或拖入文件与文件夹快速新建加密归档。</p>
        <div class="welcome-actions">
          <button class="btn-std" id="welcome-open">${IC.open(15)}<span>打开压缩包</span></button>
          <button class="btn-std" id="welcome-remote">${IC.globe(15)}<span>打开网络归档</span></button>
          <button class="btn-std" id="welcome-multi-search">${IC.multiSearch(15)}<span>跨包秒搜</span></button>
          <button class="btn-primary" id="welcome-pack">${IC.newPack(15)}<span>新建压缩</span></button>
        </div>
        ${recentHtml}
      </div>
    `;
  }

  function bindWelcomeEvents(ws) {
    ws.querySelector('#welcome-open')?.addEventListener('click', () => doPickAndOpen());
    ws.querySelector('#welcome-remote')?.addEventListener('click', () => openRemoteModal(''));
    ws.querySelector('#welcome-multi-search')?.addEventListener('click', () => openMultiSearchModal());
    ws.querySelector('#welcome-pack')?.addEventListener('click', () => openPackModal([]));
    ws.querySelector('#welcome-clear-recent')?.addEventListener('click', () => {
      state.recent = [];
      try { localStorage.removeItem(RECENT_KEY); } catch {}
      renderWorkspace();
    });
    ws.querySelectorAll('.recent-item').forEach((btn) => {
      btn.addEventListener('click', () => {
        const idx = Number(btn.dataset.recentIdx);
        const item = state.recent[idx];
        if (!item) return;
        if (item.isRemote || /^https?:\/\//i.test(item.path)) {
          doOpenRemote({ url: item.path });
        } else {
          doOpenArchive(item.path, null);
        }
      });
    });
  }

  function renderSidebarHtml() {
    const arc = state.archive;
    const { nodes: tree, childrenMap } = computeDirTree(arc.files || []);
    const ratio = arc.raw_total > 0 ? ((arc.archive_size / arc.raw_total) * 100).toFixed(1) : '100.0';
    let hasNested = false;
    let allExpanded = true;
    for (const [dirPath, kids] of childrenMap.entries()) {
      if (dirPath !== '' && kids.size > 0) {
        hasNested = true;
        if (!state.expandedDirs.has(dirPath)) allExpanded = false;
      }
    }

    return `
      <aside class="sidebar">
        <div class="sidebar-section-head">
          <span class="sidebar-section-title">目录结构</span>
          ${hasNested ? `<button type="button" class="sidebar-head-btn" id="tree-toggle-all" title="${allExpanded ? '收起所有次级目录' : '展开全部目录'}">${allExpanded ? '全部收起' : '全部展开'}</button>` : ''}
        </div>
        <div class="tree-scroll" id="tree-scroll">
          ${tree.map((node) => {
            const active = !state.searchReport && state.curDir === node.path;
            const padLeft = 6 + Math.min(node.depth, 6) * 14;
            return `
              <div class="tree-item ${active ? 'active' : ''}" role="button" tabindex="0" data-tree-dir="${esc(node.path)}" data-has-children="${node.hasChildren ? '1' : '0'}" style="padding-left:${padLeft}px" title="${esc(node.path || '根目录')}">
                <span class="tree-item-label">
                  ${node.hasChildren
                    ? `<button type="button" class="tree-chevron ${node.isExpanded ? 'open' : ''}" data-tree-toggle="${esc(node.path)}" title="${node.isExpanded ? '收起子目录' : '展开子目录'}">${IC.chevRight(11)}</button>`
                    : `<span class="tree-chevron-spacer"></span>`
                  }
                  ${fileIcon('folder', 15)}
                  <span class="tree-item-text">${esc(node.name)}</span>
                </span>
                <span class="tree-item-count mono">${node.count}</span>
              </div>
            `;
          }).join('')}
        </div>
        <div class="sidebar-summary">
          <div class="summary-row"><span class="summary-k">格式挡位</span><span class="summary-v">${esc(arc.tier)}</span></div>
          <div class="summary-row"><span class="summary-k">原始大小</span><span class="summary-v mono">${esc(formatBytes(arc.raw_total))}</span></div>
          <div class="summary-row"><span class="summary-k">归档体积</span><span class="summary-v mono">${esc(formatBytes(arc.archive_size))}</span></div>
          <div class="summary-row"><span class="summary-k">压缩比率</span><span class="summary-v mono accent">${ratio}%</span></div>
          ${arc.kind === 'mizar' ? `
            <div class="summary-row"><span class="summary-k">安全加密</span><span class="summary-v">${esc(arc.encryption)}</span></div>
            ${arc.is_multi_scope && arc.access_label ? `<div class="summary-row"><span class="summary-k">当前钥匙</span><span class="summary-v accent" title="${esc(arc.access_scopes.join(', '))}">${esc(arc.access_label)}</span></div>` : ''}
            ${(arc.volume_count || 1) > 1 ? `<div class="summary-row"><span class="summary-k">分卷数量</span><span class="summary-v mono accent">${arc.volume_count} 卷直读</span></div>` : ''}
            ${state.mountedDrive ? `<div class="summary-row"><span class="summary-k">虚拟盘</span><span class="summary-v mono" style="color:var(--success)">${esc(state.mountedDrive.drive_root)}</span></div>` : ''}
            ${arc.is_remote && arc.remote_stats ? `<div class="summary-row"><span class="summary-k">网络传输</span><span class="summary-v mono accent" title="已节省 ${calcSavedPct(arc.remote_stats)}% 流量">${esc(formatBytes(arc.remote_stats.bytes_downloaded))}</span></div>` : ''}
            <div class="summary-row"><span class="summary-k">快照版本</span><span class="summary-v mono">v${arc.active_version} / ${arc.total_snapshots}</span></div>
          ` : ''}
        </div>
      </aside>
    `;
  }

  function highlightSnippet(text, query, regexMode, icase) {
    const raw = String(text || '').slice(0, 180);
    if (!query) return esc(raw);
    try {
      const pattern = regexMode ? query : query.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const re = new RegExp(pattern, icase ? 'gi' : 'g');
      let out = '';
      let last = 0;
      let m;
      let guard = 0;
      while ((m = re.exec(raw)) !== null && guard < 20) {
        guard++;
        if (m[0].length === 0) {
          re.lastIndex++;
          continue;
        }
        out += esc(raw.slice(last, m.index));
        out += `<mark>${esc(m[0])}</mark>`;
        last = m.index + m[0].length;
      }
      out += esc(raw.slice(last));
      return out;
    } catch {
      return esc(raw);
    }
  }

  function renderRemoteBannerHtml(arc) {
    if (!arc || !arc.is_remote || !arc.remote_stats) return '';
    const st = arc.remote_stats;
    return `
      <div class="banner-bar">
        <span>网络直读（免全量下载）· 总大小 <span class="mono">${esc(formatBytes(st.total_size))}</span> · 仅传输 <strong class="mono">${esc(formatBytes(st.bytes_downloaded))}</strong>（节省 <strong>${calcSavedPct(st)}%</strong> 流量 · ${st.requests} 次 Range 请求 · 缓存命中 ${st.cache_hits} 次）</span>
        <button class="banner-link" id="btn-banner-remote-open">切换链接</button>
      </div>
    `;
  }

  function renderMountedBannerHtml() {
    const md = state.mountedDrive;
    if (!md) return '';
    return `
      <div class="banner-bar success">
        <span>虚拟盘已挂载：<strong class="mono">${esc(md.drive_root)}</strong>（${md.file_count} 个文件 · 只读按需解密 · 硬盘零解压占用）</span>
        <div class="banner-actions">
          <button class="banner-link" id="btn-banner-open-drive">打开 ${esc(md.drive_root)}</button>
          <button class="banner-link" id="btn-banner-unmount">卸载虚拟盘</button>
        </div>
      </div>
    `;
  }

  function renderVolumeBannerHtml(arc) {
    if (!arc || (arc.volume_count || 1) <= 1) return '';
    return `
      <div class="banner-bar">
        <span>分卷免合并直读模式（共 <strong>${arc.volume_count}</strong> 卷）· 支持直接浏览、全文秒搜、单文件提取与挂载虚拟盘</span>
        <button class="banner-link" id="btn-banner-merge-vol">合并为单包</button>
      </div>
    `;
  }

  function renderSearchResultsHtml() {
    const rep = state.searchReport;
    const ms = (rep.elapsed_us / 1000).toFixed(2);
    const mode = rep.used_index ? '倒排索引剪枝' : '全量扫描';

    const banner = `
      ${renderMountedBannerHtml()}
      ${renderRemoteBannerHtml(state.archive)}
      ${renderVolumeBannerHtml(state.archive)}
      <div class="banner-bar">
        <span>命中 <strong>${rep.hits.length}</strong> 处 · 扫描 ${rep.candidate_chunks} / ${rep.total_chunks} 数据块（${mode}）· <span class="mono">${ms} ms</span></span>
        <button class="banner-link" id="search-back-btn">返回文件列表</button>
      </div>
    `;

    if (rep.hits.length === 0) {
      return `${banner}<div class="empty-state"><div>未命中任何正文内容（支持纯文本、Word、Excel、PPT、PDF 免解压检索）</div></div>`;
    }

    return `
      ${banner}
      <div class="table-header search-grid">
        <div>命中文件</div>
        <div style="text-align:right;padding-right:12px">行号</div>
        <div>正文片段</div>
        <div style="text-align:right">操作</div>
      </div>
      <div class="table-scroll">
        ${rep.hits.map((h, i) => `
          <div class="file-row search-grid" data-hit-idx="${i}">
            <div class="cell-name">
              ${fileIcon(h.file_kind, 17)}
              <span class="cell-name-text mono" title="${esc(h.path)}">${esc(h.path)}</span>
            </div>
            <div class="cell-line mono">:${h.line_number}</div>
            <div class="cell-snippet mono" title="${esc(h.line_text)}">${highlightSnippet(h.line_text, rep.query, state.searchRegex, state.searchIcase)}</div>
            <div class="cell-actions">
              <button class="row-act" data-hit-open="${i}">${h.is_native_doc ? '本机打开' : '预览'}</button>
              <button class="row-act muted" data-hit-extract="${i}">提取</button>
            </div>
          </div>
        `).join('')}
      </div>
    `;
  }

  function renderFileTableHtml() {
    const arc = state.archive;
    const rows = computeVisibleRows();
    const isMizar = arc.kind === 'mizar';

    let bannerHtml = renderMountedBannerHtml() + renderRemoteBannerHtml(arc) + renderVolumeBannerHtml(arc);
    if (isMizar && arc.is_multi_scope && arc.access_label) {
      const canManageKeys = !arc.is_remote && (arc.volume_count || 1) <= 1;
      if (arc.access_is_master) {
        bannerHtml += `
          <div class="banner-bar">
            <span>管理员主密钥视角：<strong>${esc(arc.access_label)}</strong> · 已解锁全部加密权限域</span>
            <div class="banner-actions">
              ${canManageKeys ? `<button class="banner-link" id="btn-banner-manage-keys">0.1 秒管理钥匙环</button>` : ''}
              <button class="banner-link" id="btn-banner-switch-key">切换其他钥匙</button>
            </div>
          </div>
        `;
      } else {
        const scopesText = (arc.access_scopes || []).join('、') || '*';
        bannerHtml += `
          <div class="banner-bar warn">
            <span>当前钥匙视角：<strong>${esc(arc.access_label)}</strong> · 授权目录：<span class="mono">${esc(scopesText)}</span>（其他未授权目录在密码学上完全不可见）</span>
            <div class="banner-actions">
              ${canManageKeys ? `<button class="banner-link" id="btn-banner-manage-keys">改密 / 管理</button>` : ''}
              <button class="banner-link" id="btn-banner-switch-key">切换钥匙</button>
            </div>
          </div>
        `;
      }
    }
    if (isMizar && !arc.viewing_latest) {
      bannerHtml += `
        <div class="banner-bar warn">
          <span>当前正在浏览历史只读快照 <strong>v${arc.active_version}</strong>（共 ${arc.total_snapshots} 个快照，支持只读搜索与回溯提取）</span>
          <button class="banner-link" id="btn-back-latest">切回最新版本 v${arc.total_snapshots}</button>
        </div>
      `;
    }

    const allChecked = rows.length > 0 && rows.every((r) => {
      const k = r.kind === 'folder' ? r.fullPath : r.entry.path;
      return state.selected.has(k);
    });

    if (rows.length === 0) {
      return `${bannerHtml}<div class="empty-state"><div>当前目录没有匹配的文件</div></div>`;
    }

    return `
      ${bannerHtml}
      <div class="table-header browse-grid">
        <div>
          ${isMizar ? `<button class="chk-btn ${allChecked ? 'checked' : ''}" id="chk-all" title="全选 / 取消全选">${allChecked ? IC.check() : ''}</button>` : ''}
        </div>
        <div>名称</div>
        <div style="text-align:right;padding-right:14px">原始大小</div>
        <div>类型</div>
        <div style="text-align:right">快捷操作</div>
      </div>
      <div class="table-scroll" id="file-table-scroll">
        ${rows.map((r, idx) => {
          if (r.kind === 'folder') {
            const key = r.fullPath;
            const checked = state.selected.has(key);
            const focused = state.focusedKey === key;
            return `
              <div class="file-row browse-grid ${checked || focused ? 'selected' : ''}" data-row-idx="${idx}" data-key="${esc(key)}" data-is-folder="1">
                <div>
                  ${isMizar ? `<button class="chk-btn ${checked ? 'checked' : ''}" data-chk="${esc(key)}">${checked ? IC.check() : ''}</button>` : ''}
                </div>
                <div class="cell-name">
                  ${fileIcon('folder', 18)}
                  <span class="cell-name-text folder" title="${esc(r.name)}">${esc(r.name)}</span>
                </div>
                <div class="cell-size mono">${r.itemCount} 项</div>
                <div class="cell-type">文件夹</div>
                <div class="cell-actions">
                  <button class="row-act" data-enter-dir="${esc(r.fullPath)}">进入</button>
                </div>
              </div>
            `;
          }
          const e = r.entry;
          const key = e.path;
          const checked = state.selected.has(key);
          const focused = state.focusedKey === key;
          const isImg = e.file_kind === 'image';
          const isDoc = ['word', 'excel', 'ppt', 'pdf', 'doc'].includes(e.file_kind);
          return `
            <div class="file-row browse-grid ${checked || focused ? 'selected' : ''}" data-row-idx="${idx}" data-key="${esc(key)}" data-is-folder="0">
              <div>
                ${isMizar ? `<button class="chk-btn ${checked ? 'checked' : ''}" data-chk="${esc(key)}">${checked ? IC.check() : ''}</button>` : ''}
              </div>
              <div class="cell-name">
                ${fileIcon(e.file_kind, 18)}
                <span class="cell-name-text" title="${esc(e.path)}">${esc(r.name)}</span>
              </div>
              <div class="cell-size mono">${esc(formatBytes(e.size))}</div>
              <div class="cell-type">${esc(e.type_label)}</div>
              <div class="cell-actions">
                ${isImg
                  ? `<button class="row-act" data-act-img="${esc(key)}" title="纯内存无痕看图（不写硬盘）；双击整行则调用本机看图软件">无痕看图</button>`
                  : isDoc
                    ? `<button class="row-act" data-act-native="${esc(key)}" title="调用本机默认办公/PDF软件打开">打开</button>`
                    : e.is_text
                      ? `<button class="row-act" data-act-text="${esc(key)}">预览</button>`
                      : ''
                }
                <button class="row-act muted" data-act-extract="${esc(key)}">提取</button>
              </div>
            </div>
          `;
        }).join('')}
      </div>
    `;
  }

  function rerenderSidebarPreservingScroll() {
    const scrollEl = document.getElementById('tree-scroll');
    const savedTop = scrollEl ? scrollEl.scrollTop : 0;
    renderWorkspace();
    const nextScroll = document.getElementById('tree-scroll');
    if (nextScroll) nextScroll.scrollTop = savedTop;
  }

  function bindWorkspaceEvents(ws) {
    ws.querySelector('#tree-toggle-all')?.addEventListener('click', () => {
      if (!state.archive) return;
      const { childrenMap } = buildDirHierarchy(state.archive.files || []);
      let allExpanded = true;
      for (const [dirPath, kids] of childrenMap.entries()) {
        if (dirPath !== '' && kids.size > 0 && !state.expandedDirs.has(dirPath)) {
          allExpanded = false;
          break;
        }
      }
      if (allExpanded) {
        state.expandedDirs = new Set(['']);
      } else {
        state.expandedDirs = new Set(['']);
        for (const [dirPath, kids] of childrenMap.entries()) {
          if (kids.size > 0) state.expandedDirs.add(dirPath);
        }
      }
      rerenderSidebarPreservingScroll();
    });

    ws.querySelectorAll('[data-tree-toggle]').forEach((btn) => {
      btn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        const dir = btn.dataset.treeToggle ?? '';
        if (state.expandedDirs.has(dir)) state.expandedDirs.delete(dir);
        else state.expandedDirs.add(dir);
        rerenderSidebarPreservingScroll();
      });
    });

    ws.querySelectorAll('.tree-item').forEach((row) => {
      row.addEventListener('click', () => enterDir(row.dataset.treeDir || ''));
      row.addEventListener('dblclick', () => {
        if (row.dataset.hasChildren !== '1') return;
        const dir = row.dataset.treeDir || '';
        if (state.expandedDirs.has(dir)) state.expandedDirs.delete(dir);
        else state.expandedDirs.add(dir);
        rerenderSidebarPreservingScroll();
      });
    });

    ws.querySelector('#search-back-btn')?.addEventListener('click', clearSearch);
    ws.querySelector('#btn-banner-open-drive')?.addEventListener('click', () => doOpenMountedDrive());
    ws.querySelector('#btn-banner-unmount')?.addEventListener('click', () => doUnmountDrive());
    ws.querySelector('#btn-banner-merge-vol')?.addEventListener('click', () => {
      doMergeVolumes(state.archive ? state.archive.path : null);
    });
    ws.querySelector('#btn-banner-manage-keys')?.addEventListener('click', () => openKeysModal());
    ws.querySelector('#btn-banner-remote-open')?.addEventListener('click', () => {
      openRemoteModal(state.archive ? state.archive.path : '');
    });
    ws.querySelector('#btn-banner-switch-key')?.addEventListener('click', () => {
      if (!state.archive) return;
      openPasswordModal({
        mode: state.archive.is_remote ? 'open_remote' : 'open',
        title: '切换分权限钥匙',
        hint: '输入管理员主密码或其他部门的专属密码，即可立即切换查看对应的加密权限域。',
        targetPath: state.archive.path,
        errorMsg: null,
      });
    });
    ws.querySelector('#btn-back-latest')?.addEventListener('click', async () => {
      if (!state.archive) return;
      try {
        state.archive = await invoke('switch_snapshot', { version: state.archive.total_snapshots });
        state.mountedDrive = null;
        state.curDir = '';
        state.selected.clear();
        setStatus(`已切回最新快照 v${state.archive.total_snapshots}`, 'success');
        renderAll();
      } catch (e) {
        setStatus(parseErr(e).message, 'error');
      }
    });

    // Search result row bindings
    if (state.searchContent && state.searchReport) {
      const hits = state.searchReport.hits;
      ws.querySelectorAll('[data-hit-idx]').forEach((row) => {
        const idx = Number(row.dataset.hitIdx);
        const hit = hits[idx];
        row.addEventListener('dblclick', () => {
          if (!hit) return;
          if (hit.is_native_doc) doOpenNative(hit.path);
          else doPreviewText(hit.path, hit.line_number);
        });
      });
      ws.querySelectorAll('[data-hit-open]').forEach((btn) => {
        btn.addEventListener('click', (ev) => {
          ev.stopPropagation();
          const hit = hits[Number(btn.dataset.hitOpen)];
          if (!hit) return;
          if (hit.is_native_doc) doOpenNative(hit.path);
          else doPreviewText(hit.path, hit.line_number);
        });
      });
      ws.querySelectorAll('[data-hit-extract]').forEach((btn) => {
        btn.addEventListener('click', (ev) => {
          ev.stopPropagation();
          const hit = hits[Number(btn.dataset.hitExtract)];
          if (hit) doExtractSingle(hit.path);
        });
      });
      return;
    }

    // File table bindings
    const rows = computeVisibleRows();
    ws.querySelector('#chk-all')?.addEventListener('click', () => {
      const allSelected = rows.length > 0 && rows.every((r) => state.selected.has(r.kind === 'folder' ? r.fullPath : r.entry.path));
      state.selected.clear();
      if (!allSelected) {
        for (const r of rows) {
          state.selected.add(r.kind === 'folder' ? r.fullPath : r.entry.path);
        }
      }
      renderCommandBar();
      renderWorkspace();
      renderStatus();
    });

    ws.querySelectorAll('[data-chk]').forEach((btn) => {
      btn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        const k = btn.dataset.chk;
        if (state.selected.has(k)) state.selected.delete(k);
        else state.selected.add(k);
        state.focusedKey = k;
        renderCommandBar();
        renderWorkspace();
        renderStatus();
      });
    });

    ws.querySelectorAll('[data-row-idx]').forEach((rowEl) => {
      const idx = Number(rowEl.dataset.rowIdx);
      const r = rows[idx];
      if (!r) return;
      const key = r.kind === 'folder' ? r.fullPath : r.entry.path;

      rowEl.addEventListener('click', () => {
        state.focusedKey = key;
        ws.querySelectorAll('.file-row').forEach((x) => {
          const xk = x.dataset.key;
          x.classList.toggle('selected', xk === key || state.selected.has(xk));
        });
      });

      rowEl.addEventListener('dblclick', () => {
        if (r.kind === 'folder') {
          enterDir(r.fullPath);
          return;
        }
        const e = r.entry;
        if (['word', 'excel', 'ppt', 'pdf', 'doc', 'image'].includes(e.file_kind)) {
          doOpenNative(e.path);
        } else if (e.is_text) {
          doPreviewText(e.path, null);
        } else {
          doExtractSingle(e.path);
        }
      });

      rowEl.addEventListener('contextmenu', (ev) => {
        ev.preventDefault();
        state.focusedKey = key;
        showRowContextMenu(ev.clientX, ev.clientY, r);
      });
    });

    ws.querySelectorAll('[data-enter-dir]').forEach((b) => {
      b.addEventListener('click', (ev) => { ev.stopPropagation(); enterDir(b.dataset.enterDir); });
    });
    ws.querySelectorAll('[data-act-img]').forEach((b) => {
      b.addEventListener('click', (ev) => { ev.stopPropagation(); doPreviewImage(b.dataset.actImg); });
    });
    ws.querySelectorAll('[data-act-native]').forEach((b) => {
      b.addEventListener('click', (ev) => { ev.stopPropagation(); doOpenNative(b.dataset.actNative); });
    });
    ws.querySelectorAll('[data-act-text]').forEach((b) => {
      b.addEventListener('click', (ev) => { ev.stopPropagation(); doPreviewText(b.dataset.actText, null); });
    });
    ws.querySelectorAll('[data-act-extract]').forEach((b) => {
      b.addEventListener('click', (ev) => { ev.stopPropagation(); doExtractSingle(b.dataset.actExtract); });
    });
  }

  /* ---------------- Context Menu & Append Dropdown ---------------- */

  function hideContextMenu() {
    const menu = document.getElementById('context-menu');
    menu.classList.add('hidden');
    delete menu.dataset.owner;
  }

  function showMenuAt(x, y, items, owner = '') {
    const menu = document.getElementById('context-menu');
    menu.dataset.owner = owner;
    menu.innerHTML = items.map((it, idx) => {
      if (it.sep) return `<div class="ctx-sep"></div>`;
      return `<button class="ctx-item ${it.danger ? 'danger' : ''}" data-ctx="${idx}" ${it.disabled ? 'disabled' : ''}>
        <span style="display:inline-flex;color:inherit;opacity:0.85">${it.icon || ''}</span>
        <span>${esc(it.label)}</span>
      </button>`;
    }).join('');
    menu.classList.remove('hidden');

    const rect = menu.getBoundingClientRect();
    const left = Math.min(x, window.innerWidth - rect.width - 8);
    const top = Math.min(y, window.innerHeight - rect.height - 8);
    menu.style.left = `${Math.max(8, left)}px`;
    menu.style.top = `${Math.max(8, top)}px`;

    menu.querySelectorAll('[data-ctx]').forEach((btn) => {
      btn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        const it = items[Number(btn.dataset.ctx)];
        hideContextMenu();
        if (it && it.action) it.action();
      });
    });
  }

  function showAppendMenu(anchorBtn) {
    const r = anchorBtn.getBoundingClientRect();
    showMenuAt(
      r.left,
      r.bottom + 4,
      [
        { label: '追加文件...', icon: IC.append(14), action: () => doAppend(false) },
        { label: '追加整个文件夹...', icon: IC.newPack(14), action: () => doAppend(true) },
      ],
      'append'
    );
  }

  function showMountMenu(anchorBtn) {
    const r = anchorBtn.getBoundingClientRect();
    const root = state.mountedDrive ? state.mountedDrive.drive_root : 'M:\\';
    showMenuAt(
      r.left,
      r.bottom + 4,
      [
        { label: `在资源管理器打开 ${root}`, icon: IC.ext(14), action: () => doOpenMountedDrive() },
        { label: '更换盘符重新挂载...', icon: IC.drive(14), action: () => openMountPickModal() },
        { sep: true },
        { label: `卸载虚拟盘 ${root}`, icon: IC.trash(14), danger: true, action: () => doUnmountDrive() },
      ],
      'mount'
    );
  }

  function showToolsMenu(anchorBtn) {
    const r = anchorBtn.getBoundingClientRect();
    const arc = state.archive;
    const isRemote = !!(arc && arc.is_remote);
    const isSplit = !!arc && (arc.volume_count || 1) > 1;
    showMenuAt(
      r.left,
      r.bottom + 4,
      [
        {
          label: '智能分卷（切分为 .part001..N）...',
          icon: IC.split(14),
          disabled: isRemote || isSplit,
          action: () => openSplitModal(),
        },
        {
          label: isSplit ? '合并当前分卷为单包' : '合并分卷（选择任意分卷）...',
          icon: IC.convert(14),
          action: () => doMergeVolumes(isSplit ? arc.path : null),
        },
        {
          label: '选择盘符挂载虚拟盘...',
          icon: IC.drive(14),
          action: () => openMountPickModal(),
        },
        { sep: true },
        { label: '逐块校验（BLAKE3 / AEAD）', icon: IC.shield(14), action: () => doVerify() },
        { label: '归档属性', icon: IC.info(14), action: () => openInfoModal() },
      ],
      'tools'
    );
  }

  function showRowContextMenu(x, y, r) {
    const isMizar = state.archive && state.archive.kind === 'mizar';
    const isSplit = !!state.archive && (state.archive.volume_count || 1) > 1;
    const canMutate = isMizar && state.archive.viewing_latest && !state.archive.is_multi_scope && !state.archive.is_remote && !isSplit;
    const key = r.kind === 'folder' ? r.fullPath : r.entry.path;
    const checked = state.selected.has(key);

    const items = [];
    if (r.kind === 'folder') {
      items.push({ label: '打开文件夹', icon: IC.open(14), action: () => enterDir(r.fullPath) });
      if (isMizar) {
        items.push({ label: '提取此文件夹...', icon: IC.extract(14), action: () => { state.selected = new Set([key]); doExtract(true); } });
      }
    } else {
      const e = r.entry;
      const isImg = e.file_kind === 'image';
      const isDoc = ['word', 'excel', 'ppt', 'pdf', 'doc'].includes(e.file_kind);
      if (isDoc || isImg) {
        items.push({ label: '用本机默认软件打开', icon: IC.ext(14), action: () => doOpenNative(e.path) });
      }
      if (isImg) {
        items.push({ label: '无痕看图（纯内存）', icon: IC.eye(14), action: () => doPreviewImage(e.path) });
      }
      if (e.is_text) {
        items.push({ label: '无痕文本预览', icon: IC.eye(14), action: () => doPreviewText(e.path, null) });
      }
      items.push({ label: '单独提取另存为...', icon: IC.extract(14), action: () => doExtractSingle(e.path) });
    }

    if (isMizar) {
      items.push({ sep: true });
      items.push({
        label: checked ? '取消勾选' : '勾选此项',
        icon: IC.check(),
        action: () => {
          if (checked) state.selected.delete(key);
          else state.selected.add(key);
          renderCommandBar();
          renderWorkspace();
          renderStatus();
        },
      });
      items.push({
        label: '从归档增量移除',
        icon: IC.trash(14),
        danger: true,
        disabled: !canMutate,
        action: () => doRemoveSelected([key]),
      });
    }
    showMenuAt(x, y, items);
  }

  /* ---------------- Rendering: Status Bar ---------------- */

  function renderStatus() {
    const left = document.getElementById('status-left');
    const right = document.getElementById('status-right');
    left.textContent = state.statusText;
    left.className = 'status-left' + (state.statusKind === 'success' ? ' success' : state.statusKind === 'error' ? ' error' : '');

    if (!state.archive) {
      right.innerHTML = `<span>Mizar v${esc(state.version)}</span>`;
      return;
    }
    const arc = state.archive;
    const ratio = arc.raw_total > 0 ? ((arc.archive_size / arc.raw_total) * 100).toFixed(1) : '100.0';
    const selTag = state.selected.size > 0 ? `<span>已选 ${state.selected.size} 项</span><span>·</span>` : '';
    const idxTag = arc.kind === 'mizar'
      ? `<span>·</span><span style="color:${arc.has_index ? 'var(--success)' : 'var(--text-muted)'}">索引:${arc.has_index ? '开' : '关'}</span>`
      : '';
    const keyTag = arc.is_multi_scope && arc.access_label
      ? `<span>·</span><span style="color:var(--accent-fg)">钥匙:${esc(arc.access_label)}</span>`
      : '';
    const netTag = arc.is_remote && arc.remote_stats
      ? `<span>·</span><span style="color:var(--accent-fg)">直读省流 ${calcSavedPct(arc.remote_stats)}%</span>`
      : '';
    const volTag = (arc.volume_count || 1) > 1
      ? `<span>·</span><span style="color:var(--accent-fg)">${arc.volume_count} 卷直读</span>`
      : '';
    const mntTag = state.mountedDrive
      ? `<span>·</span><span style="color:var(--success)">虚拟盘 ${esc(state.mountedDrive.drive_root)}</span>`
      : '';
    right.innerHTML = `
      ${selTag}
      <span>${esc(formatBytes(arc.raw_total))} → ${esc(formatBytes(arc.archive_size))} (${ratio}%)</span>
      <span>·</span>
      <span>${esc(arc.tier)}</span>
      <span>·</span>
      <span>${esc(arc.encryption)}</span>
      ${keyTag}
      ${volTag}
      ${mntTag}
      ${netTag}
      ${idxTag}
    `;
  }

  /* ---------------- Rendering: Modals ---------------- */

  function renderModal() {
    const backdrop = document.getElementById('modal-backdrop');

    // Progress modal takes priority when running
    if (state.progress) {
      const p = state.progress;
      const pct = Math.round((p.fraction || 0) * 100);
      const sec = (p.elapsed_ms || 0) / 1000;
      const speed = sec > 0.05 && p.done_bytes > 0 ? `${(p.done_bytes / 1048576 / sec).toFixed(1)} MiB/s` : '—';
      backdrop.classList.remove('hidden');
      backdrop.innerHTML = `
        <div class="modal-dialog compact">
          <div class="modal-header">
            <div class="modal-title">${esc(p.title)}</div>
          </div>
          <div class="modal-body">
            <div class="summary-row">
              <span style="font-weight:600">${esc(p.phase)}</span>
              <span class="mono" style="color:var(--text-secondary)">${pct}% · ${sec.toFixed(1)}s · ${speed}</span>
            </div>
            <div class="prog-track"><div class="prog-fill" style="width:${pct}%"></div></div>
            <div class="summary-row" style="font-size:12px;color:var(--text-muted)">
              <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(p.detail)}</span>
              <span class="mono">${p.total_bytes > 0 ? `${formatBytes(p.done_bytes)} / ${formatBytes(p.total_bytes)}` : ''}</span>
            </div>
          </div>
        </div>
      `;
      return;
    }

    if (!state.modal) {
      backdrop.classList.add('hidden');
      backdrop.innerHTML = '';
      return;
    }

    backdrop.classList.remove('hidden');
    const m = state.modal;
    if (m.type === 'pack') renderPackModal(backdrop, m);
    else if (m.type === 'remote') renderRemoteModal(backdrop, m);
    else if (m.type === 'password') renderPasswordModal(backdrop, m);
    else if (m.type === 'text_preview') renderTextPreviewModal(backdrop, m);
    else if (m.type === 'image_preview') renderImagePreviewModal(backdrop, m);
    else if (m.type === 'history') renderHistoryModal(backdrop, m);
    else if (m.type === 'info') renderInfoModal(backdrop, m);
    else if (m.type === 'multi_search') renderMultiSearchModal(backdrop, m);
    else if (m.type === 'keys') renderKeysModal(backdrop, m);
    else if (m.type === 'split') renderSplitModal(backdrop, m);
    else if (m.type === 'mount_pick') renderMountPickModal(backdrop, m);
  }

  function renderPackModal(backdrop, m) {
    const isMulti = m.enableEncrypt && m.encMode === 'multi';
    const pwPlaceholder = isMulti ? '管理员主密码（解锁全部文件）' : '输入加密密码';
    const pw2Placeholder = isMulti ? '再次确认管理员主密码' : '再次确认密码';

    const candPathSet = new Set(m.scopeCandidates.map((c) => c.path));
    const scopeKeysHtml = isMulti ? `
      <div class="scope-keys-wrap">
        <div class="summary-row">
          <span class="field-label" style="margin:0">分域钥匙配置（不同密码解锁不同目录，未授权目录密码学不可见）</span>
          <button class="btn-std btn-sm" id="pk-add-key">+ 添加分域钥匙</button>
        </div>
        ${m.scopeCandidates.length === 0 ? `<div class="scope-hint">提示：先在上方添加文件夹或文件后，即可在此一键勾选目录，或点击按钮弹出资源管理器选择任意深层子文件夹/文件。</div>` : ''}
        <div class="scope-keys-list">
          ${m.scopeKeys.map((sk, idx) => {
            const extraScopes = sk.selectedScopes.filter((p) => !candPathSet.has(p));
            const meta = sk.scopeMeta || {};
            return `
            <div class="scope-key-card" data-sk-idx="${idx}">
              <div class="field-row">
                <div class="fluent-input" style="flex:0 0 156px">
                  <input type="text" data-sk-label="${idx}" value="${esc(sk.label)}" placeholder="角色名（如 财务部）" />
                </div>
                <div class="fluent-input" style="flex:1">
                  <input type="password" data-sk-pw="${idx}" value="${esc(sk.password)}" placeholder="该角色专属独立密码" />
                </div>
                <button class="btn-ghost btn-sm danger" data-sk-rm="${idx}" ${m.scopeKeys.length <= 1 ? 'disabled' : ''}>删除</button>
              </div>
              ${m.scopeCandidates.length > 0 ? `
                <div>
                  <div class="scope-chips-label" style="margin-bottom:4px">快捷勾选一级目录 / 文件（支持多选，共享目录零冗余存储）：</div>
                  <div class="scope-chips">
                    ${m.scopeCandidates.map((cand) => {
                      const sel = sk.selectedScopes.includes(cand.path);
                      return `<button type="button" class="scope-chip ${sel ? 'selected' : ''}" data-sk-chip="${idx}" data-chip-path="${esc(cand.path)}" title="${esc(cand.path)}">${cand.is_dir ? '📁' : '📄'} ${esc(cand.path)}</button>`;
                    }).join('')}
                  </div>
                </div>
              ` : ''}
              <div class="field-row" style="flex-wrap:wrap">
                <button type="button" class="btn-std btn-sm" data-sk-pick-dir="${idx}" ${m.inputs.length === 0 ? 'disabled' : ''} title="打开 Windows 资源管理器选择授权子文件夹（支持 Ctrl 多选）">${IC.open(13)}<span>选择子文件夹...</span></button>
                <button type="button" class="btn-std btn-sm" data-sk-pick-file="${idx}" ${m.inputs.length === 0 ? 'disabled' : ''} title="打开 Windows 资源管理器选择授权文件（支持 Ctrl 多选）">${IC.append(13)}<span>选择文件...</span></button>
                ${sk.selectedScopes.length > 0 ? `<button type="button" class="btn-ghost btn-sm" data-sk-clear-scopes="${idx}" style="color:var(--text-muted)">清空已选 (${sk.selectedScopes.length})</button>` : ''}
              </div>
              ${extraScopes.length > 0 ? `
                <div>
                  <div class="scope-chips-label" style="margin-bottom:4px">已通过资源管理器选择的深层子目录 / 文件（点击移除）：</div>
                  <div class="scope-chips">
                    ${extraScopes.map((p) => `<button type="button" class="scope-chip selected mono" data-sk-rm-scope="${idx}" data-rm-path="${esc(p)}" title="点击移除 ${esc(p)}">${meta[p] === false ? '📄' : '📁'} ${esc(p)} ✕</button>`).join('')}
                  </div>
                </div>
              ` : ''}
            </div>
          `;
          }).join('')}
        </div>
      </div>
    ` : '';

    backdrop.innerHTML = `
      <div class="modal-dialog ${isMulti ? 'wide' : ''}">
        <div class="modal-header">
          <div class="modal-title">新建压缩归档</div>
          <button class="btn-ghost btn-icon" id="m-close">✕</button>
        </div>
        <div class="modal-body">
          <div>
            <div class="summary-row" style="margin-bottom:6px">
              <span class="field-label" style="margin:0">待压缩文件 / 文件夹</span>
              <div class="field-row">
                <button class="btn-std btn-sm" id="pk-add-files">+ 添加文件</button>
                <button class="btn-std btn-sm" id="pk-add-folder">+ 添加文件夹</button>
                <button class="btn-ghost btn-sm" id="pk-clear" ${m.inputs.length === 0 ? 'disabled' : ''}>清空</button>
              </div>
            </div>
            <div class="input-list">
              ${m.inputs.length === 0
                ? `<div style="padding:14px;text-align:center;color:var(--text-muted);font-size:12px">尚未添加项目，点击上方按钮添加或直接拖拽到窗口</div>`
                : m.inputs.map((p, i) => `
                  <div class="input-list-item">
                    <span class="mono" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(p)}">${esc(p)}</span>
                    <button class="btn-ghost btn-sm" data-pk-rm="${i}" style="height:22px">移除</button>
                  </div>
                `).join('')
              }
            </div>
          </div>

          <div>
            <label class="field-label">输出压缩包路径</label>
            <div class="field-row">
              <div class="fluent-input" style="flex:1">
                <input type="text" id="pk-out" value="${esc(m.outputPath)}" placeholder="例如 D:\\Backup\\archive.mzb" />
              </div>
              <button class="btn-std" id="pk-browse">浏览...</button>
            </div>
          </div>

          <div>
            <label class="field-label">压缩挡位（专属格式）</label>
            <div class="tier-grid">
              <button class="tier-card ${m.tier === 'fast' ? 'selected' : ''}" data-pk-tier="fast">
                <div class="tier-card-title">极速 .mzf</div>
                <div class="tier-card-sub">LZ4 · 超高速瞬压</div>
              </button>
              <button class="tier-card ${m.tier === 'balanced' ? 'selected' : ''}" data-pk-tier="balanced">
                <div class="tier-card-title">均衡 .mzb</div>
                <div class="tier-card-sub">Zstd · 默认推荐</div>
              </button>
              <button class="tier-card ${m.tier === 'extreme' ? 'selected' : ''}" data-pk-tier="extreme">
                <div class="tier-card-title">极限 .mzx</div>
                <div class="tier-card-sub">LZMA2 · 超小体积</div>
              </button>
            </div>
          </div>

          <div>
            <label class="field-label">智能分卷（可选，切分为 .part001.mzb 等且每卷保留专属图标、免合并直读）</label>
            <div class="field-row">
              <select class="select-std" id="pk-split-preset" style="height:32px;flex:1">
                <option value="" ${m.splitPreset === '' ? 'selected' : ''}>不分卷（生成单个压缩包）</option>
                <option value="50M" ${m.splitPreset === '50M' ? 'selected' : ''}>50 MiB / 卷 · 邮箱附件</option>
                <option value="190M" ${m.splitPreset === '190M' ? 'selected' : ''}>190 MiB / 卷 · 微信 / 聊天传输</option>
                <option value="1900M" ${m.splitPreset === '1900M' ? 'selected' : ''}>1.9 GiB / 卷 · GitHub Release</option>
                <option value="3900M" ${m.splitPreset === '3900M' ? 'selected' : ''}>3.9 GiB / 卷 · FAT32 U 盘</option>
                <option value="custom" ${m.splitPreset === 'custom' ? 'selected' : ''}>自定义单卷大小...</option>
              </select>
              ${m.splitPreset === 'custom' ? `<div class="fluent-input" style="flex:1"><input type="text" id="pk-split-custom" value="${esc(m.splitCustom)}" placeholder="如 100M / 500M / 1.5G" /></div>` : ''}
            </div>
          </div>

          <div class="field-box">
            <label class="check-line">
              <input type="checkbox" id="pk-enc" ${m.enableEncrypt ? 'checked' : ''} />
              <strong>启用加密保护（Argon2id + XChaCha20-Poly1305）</strong>
            </label>
            ${m.enableEncrypt ? `
              <div class="field-row" style="gap:14px;flex-wrap:wrap">
                <label class="check-line"><input type="radio" name="encmode" id="pk-stealth" ${m.encMode === 'stealth' ? 'checked' : ''} />隐身加密（加密文件名）</label>
                <label class="check-line"><input type="radio" name="encmode" id="pk-content" ${m.encMode === 'content' ? 'checked' : ''} />仅加密内容（列表可见）</label>
                <label class="check-line"><input type="radio" name="encmode" id="pk-multi" ${m.encMode === 'multi' ? 'checked' : ''} />多密码分权限（一包多钥匙）</label>
              </div>
              <div class="field-row">
                <div class="fluent-input" style="flex:1"><input type="password" id="pk-pw" value="${esc(m.password)}" placeholder="${esc(pwPlaceholder)}" /></div>
                <div class="fluent-input" style="flex:1"><input type="password" id="pk-pw2" value="${esc(m.passwordConfirm)}" placeholder="${esc(pw2Placeholder)}" /></div>
              </div>
              ${scopeKeysHtml}
              <label class="check-line">
                <input type="checkbox" id="pk-kdf-high" ${m.kdfHigh ? 'checked' : ''} />
                <span>高强度 Argon2id（256 MiB 抗暴力破解，解锁需约 0.5 秒）</span>
              </label>
            ` : ''}
            <label class="check-line">
              <input type="checkbox" id="pk-idx" ${m.buildIndex ? 'checked' : ''} />
              <span>默认开启免解压全文检索索引（支持纯文本 + Word / Excel / PPT / PDF）</span>
            </label>
          </div>

          ${m.errorMsg ? `<div class="alert-err">${esc(m.errorMsg)}</div>` : ''}
          ${m.lastCreated ? `
            <div class="alert-ok">
              <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">打包完成：${esc(m.lastCreated)}</span>
              <button class="btn-primary btn-sm" id="pk-open-created">立即打开</button>
            </div>
          ` : ''}
        </div>
        <div class="modal-footer">
          <button class="btn-std" id="m-cancel">关闭</button>
          <button class="btn-primary" id="pk-submit">${IC.newPack(14)}<span>开始压缩</span></button>
        </div>
      </div>
    `;

    const close = () => { state.modal = null; renderModal(); };
    backdrop.querySelector('#m-close')?.addEventListener('click', close);
    backdrop.querySelector('#m-cancel')?.addEventListener('click', close);
    backdrop.querySelector('#pk-add-files')?.addEventListener('click', async () => {
      const files = await invoke('pick_pack_files');
      for (const f of files) {
        if (!m.inputs.includes(f)) m.inputs.push(f);
      }
      if (m.inputs.length > 0 && !m.outputPath) {
        m.outputPath = await invoke('default_pack_output', { firstInput: m.inputs[0], tier: m.tier });
      }
      await refreshPackScopeCandidates(m);
      renderModal();
    });
    backdrop.querySelector('#pk-add-folder')?.addEventListener('click', async () => {
      const dir = await invoke('pick_pack_folder');
      if (dir && !m.inputs.includes(dir)) {
        m.inputs.push(dir);
        if (!m.outputPath) {
          m.outputPath = await invoke('default_pack_output', { firstInput: dir, tier: m.tier });
        }
        await refreshPackScopeCandidates(m);
        renderModal();
      }
    });
    backdrop.querySelector('#pk-clear')?.addEventListener('click', async () => {
      m.inputs = [];
      await refreshPackScopeCandidates(m);
      renderModal();
    });
    backdrop.querySelectorAll('[data-pk-rm]').forEach((b) => {
      b.addEventListener('click', async () => {
        m.inputs.splice(Number(b.dataset.pkRm), 1);
        await refreshPackScopeCandidates(m);
        renderModal();
      });
    });
    backdrop.querySelector('#pk-out')?.addEventListener('input', (ev) => { m.outputPath = ev.target.value; });
    backdrop.querySelector('#pk-browse')?.addEventListener('click', async () => {
      const out = await invoke('pick_save_archive', { tier: m.tier, suggested: m.outputPath || null });
      if (out) { m.outputPath = out; renderModal(); }
    });
    backdrop.querySelectorAll('[data-pk-tier]').forEach((b) => {
      b.addEventListener('click', async () => {
        m.tier = b.dataset.pkTier;
        if (m.outputPath) {
          m.outputPath = await invoke('sync_output_tier_ext', { currentOutput: m.outputPath, tier: m.tier });
        }
        renderModal();
      });
    });
    backdrop.querySelector('#pk-enc')?.addEventListener('change', (ev) => { m.enableEncrypt = ev.target.checked; renderModal(); });
    backdrop.querySelector('#pk-pw')?.addEventListener('input', (ev) => { m.password = ev.target.value; });
    backdrop.querySelector('#pk-pw2')?.addEventListener('input', (ev) => { m.passwordConfirm = ev.target.value; });
    backdrop.querySelector('#pk-stealth')?.addEventListener('change', () => { m.encMode = 'stealth'; renderModal(); });
    backdrop.querySelector('#pk-content')?.addEventListener('change', () => { m.encMode = 'content'; renderModal(); });
    backdrop.querySelector('#pk-multi')?.addEventListener('change', async () => {
      m.encMode = 'multi';
      if (m.scopeKeys.length === 0) {
        m.scopeKeys.push({ label: '外部成员', password: '', selectedScopes: [], scopeMeta: {} });
      }
      if (m.inputs.length > 0 && m.scopeCandidates.length === 0) {
        await refreshPackScopeCandidates(m);
      }
      renderModal();
    });
    backdrop.querySelector('#pk-add-key')?.addEventListener('click', () => {
      if (m.scopeKeys.length >= 63) {
        m.errorMsg = '单份归档最多支持 63 把分域钥匙（含管理员主密码共 64 把）';
        renderModal();
        return;
      }
      m.scopeKeys.push({
        label: `部门钥匙 ${m.scopeKeys.length + 1}`,
        password: '',
        selectedScopes: [],
        scopeMeta: {},
      });
      renderModal();
    });
    backdrop.querySelectorAll('[data-sk-label]').forEach((el) => {
      el.addEventListener('input', (ev) => { m.scopeKeys[Number(el.dataset.skLabel)].label = ev.target.value; });
    });
    backdrop.querySelectorAll('[data-sk-pw]').forEach((el) => {
      el.addEventListener('input', (ev) => { m.scopeKeys[Number(el.dataset.skPw)].password = ev.target.value; });
    });
    const pickScopesForKey = async (idx, pickFolders) => {
      const sk = m.scopeKeys[idx];
      if (!sk) return;
      try {
        const res = await invoke('pick_scope_targets', { inputs: m.inputs, pickFolders });
        if (!sk.scopeMeta) sk.scopeMeta = {};
        for (const item of res.scopes || []) {
          if (!sk.selectedScopes.includes(item.path)) {
            sk.selectedScopes.push(item.path);
          }
          sk.scopeMeta[item.path] = !!item.is_dir;
        }
        if (res.ignored_outside > 0) {
          m.errorMsg = `已忽略 ${res.ignored_outside} 项不在上方「待压缩文件 / 文件夹」范围内的路径；请先在上方添加对应根目录后再选择。`;
        } else {
          m.errorMsg = null;
        }
        renderModal();
      } catch (e) {
        m.errorMsg = parseErr(e).message;
        renderModal();
      }
    };
    backdrop.querySelectorAll('[data-sk-pick-dir]').forEach((b) => {
      b.addEventListener('click', () => pickScopesForKey(Number(b.dataset.skPickDir), true));
    });
    backdrop.querySelectorAll('[data-sk-pick-file]').forEach((b) => {
      b.addEventListener('click', () => pickScopesForKey(Number(b.dataset.skPickFile), false));
    });
    backdrop.querySelectorAll('[data-sk-clear-scopes]').forEach((b) => {
      b.addEventListener('click', () => {
        const sk = m.scopeKeys[Number(b.dataset.skClearScopes)];
        if (sk) {
          sk.selectedScopes = [];
          sk.scopeMeta = {};
          renderModal();
        }
      });
    });
    backdrop.querySelectorAll('[data-sk-rm-scope]').forEach((b) => {
      b.addEventListener('click', () => {
        const sk = m.scopeKeys[Number(b.dataset.skRmScope)];
        const path = b.dataset.rmPath;
        if (!sk || !path) return;
        sk.selectedScopes = sk.selectedScopes.filter((p) => p !== path);
        renderModal();
      });
    });
    backdrop.querySelectorAll('[data-sk-rm]').forEach((b) => {
      b.addEventListener('click', () => {
        if (m.scopeKeys.length <= 1) return;
        m.scopeKeys.splice(Number(b.dataset.skRm), 1);
        renderModal();
      });
    });
    backdrop.querySelectorAll('[data-sk-chip]').forEach((b) => {
      b.addEventListener('click', () => {
        const sk = m.scopeKeys[Number(b.dataset.skChip)];
        const path = b.dataset.chipPath;
        if (!sk || !path) return;
        const pos = sk.selectedScopes.indexOf(path);
        if (pos >= 0) sk.selectedScopes.splice(pos, 1);
        else sk.selectedScopes.push(path);
        renderModal();
      });
    });
    backdrop.querySelector('#pk-kdf-high')?.addEventListener('change', (ev) => { m.kdfHigh = ev.target.checked; });
    backdrop.querySelector('#pk-idx')?.addEventListener('change', (ev) => { m.buildIndex = ev.target.checked; });
    backdrop.querySelector('#pk-split-preset')?.addEventListener('change', (ev) => {
      m.splitPreset = ev.target.value;
      renderModal();
    });
    backdrop.querySelector('#pk-split-custom')?.addEventListener('input', (ev) => { m.splitCustom = ev.target.value; });
    backdrop.querySelector('#pk-open-created')?.addEventListener('click', () => {
      const p = m.lastCreated;
      const pw = m.enableEncrypt ? m.password : null;
      state.modal = null;
      renderModal();
      doOpenArchive(p, pw);
    });
    backdrop.querySelector('#pk-submit')?.addEventListener('click', async () => {
      if (m.inputs.length === 0) { m.errorMsg = '请先添加至少一个文件或文件夹'; renderModal(); return; }
      if (!m.outputPath.trim()) { m.errorMsg = '请指定输出压缩包路径'; renderModal(); return; }
      let builtScopeKeys = [];
      if (m.enableEncrypt) {
        if (!m.password) {
          m.errorMsg = m.encMode === 'multi' ? '请输入管理员主密码' : '启用加密时密码不能为空';
          renderModal();
          return;
        }
        if (m.password !== m.passwordConfirm) { m.errorMsg = '两次输入的密码不一致'; renderModal(); return; }
        if (m.encMode === 'multi') {
          if (m.scopeKeys.length === 0) { m.errorMsg = '多密码分权限模式至少需要添加 1 把分域钥匙'; renderModal(); return; }
          const seenPw = new Set([m.password]);
          for (let i = 0; i < m.scopeKeys.length; i++) {
            const sk = m.scopeKeys[i];
            const name = sk.label.trim() || `分域钥匙 #${i + 1}`;
            if (!sk.password) { m.errorMsg = `「${name}」的专属密码不能为空`; renderModal(); return; }
            if (seenPw.has(sk.password)) { m.errorMsg = `「${name}」的密码与主密码或其他钥匙重复，请分别设置独立密码`; renderModal(); return; }
            seenPw.add(sk.password);
            const scopes = Array.from(new Set(sk.selectedScopes));
            if (scopes.length === 0) {
              m.errorMsg = `请为「${name}」勾选或通过资源管理器选择至少一个授权文件夹 / 文件`;
              renderModal();
              return;
            }
            builtScopeKeys.push({ label: name, password: sk.password, scopes });
          }
        }
      }
      const splitSize = m.splitPreset === 'custom' ? m.splitCustom.trim() : m.splitPreset;
      if (m.splitPreset === 'custom' && !splitSize) {
        m.errorMsg = '请输入自定义单卷大小（例如 100M、500M、1.5G）';
        renderModal();
        return;
      }
      m.errorMsg = null;
      m.lastCreated = null;
      state.busy = true;
      showProgressModal(m.enableEncrypt && m.encMode === 'multi' ? '正在构建多权限加密域并并行压缩' : '正在多核并行压缩打包');
      try {
        const stats = await invoke('pack_archive', {
          req: {
            inputs: m.inputs,
            output_path: m.outputPath.trim(),
            tier: m.tier,
            enable_encrypt: m.enableEncrypt,
            stealth_mode: m.encMode === 'stealth',
            multi_scope: m.enableEncrypt && m.encMode === 'multi',
            scope_keys: builtScopeKeys,
            kdf_high: m.kdfHigh,
            password: m.enableEncrypt ? m.password : '',
            build_index: m.buildIndex,
            split_size: splitSize || null,
          },
        });
        m.lastCreated = stats.output_path;
        const ratio = stats.raw_bytes > 0 ? ((stats.archive_bytes / stats.raw_bytes) * 100).toFixed(1) : '100.0';
        setStatus(
          `打包完成：${stats.output_path}（${formatBytes(stats.raw_bytes)} → ${formatBytes(stats.archive_bytes)}，${ratio}% · 去重 ${stats.deduplicated_refs} 块 · ${stats.elapsed_ms} ms）`,
          'success'
        );
      } catch (e) {
        m.errorMsg = parseErr(e).message;
        setStatus(`打包失败：${m.errorMsg}`, 'error');
      } finally {
        state.busy = false;
        hideProgressModal();
        renderAll();
      }
    });
  }

  function renderRemoteModal(backdrop, m) {
    backdrop.innerHTML = `
      <div class="modal-dialog">
        <div class="modal-header">
          <div class="modal-title">打开网络归档（HTTP / NAS / WebDAV 免全量下载直读）</div>
          <button class="btn-ghost btn-icon" id="m-close">✕</button>
        </div>
        <div class="modal-body">
          <div>
            <label class="field-label">归档直链 URL（支持 .mzf / .mzb / .mzx）</label>
            <div class="fluent-input">
              <input type="text" id="rm-url" value="${esc(m.url)}" placeholder="例如 https://nas.example.com/archive.mzb 或 http://127.0.0.1:8765/demo.mzb" />
            </div>
          </div>

          <div class="field-box">
            <label class="field-label" style="margin:0">服务器访问鉴权（私有 NAS / WebDAV / 对象存储可选）</label>
            <div class="field-row" style="gap:14px;flex-wrap:wrap">
              <label class="check-line"><input type="radio" name="rmauth" id="rm-auth-none" ${m.authMode === 'none' ? 'checked' : ''} />公开直链 / 预签名 URL</label>
              <label class="check-line"><input type="radio" name="rmauth" id="rm-auth-basic" ${m.authMode === 'basic' ? 'checked' : ''} />账号密码 (WebDAV / Basic)</label>
              <label class="check-line"><input type="radio" name="rmauth" id="rm-auth-bearer" ${m.authMode === 'bearer' ? 'checked' : ''} />Bearer Token</label>
            </div>
            ${m.authMode === 'basic' ? `
              <div class="field-row">
                <div class="fluent-input" style="flex:1"><input type="text" id="rm-user" value="${esc(m.httpUser)}" placeholder="用户名" /></div>
                <div class="fluent-input" style="flex:1"><input type="password" id="rm-pass" value="${esc(m.httpPass)}" placeholder="密码" /></div>
              </div>
            ` : ''}
            ${m.authMode === 'bearer' ? `
              <div class="fluent-input"><input type="password" id="rm-token" value="${esc(m.httpToken)}" placeholder="粘贴 Bearer Token" /></div>
            ` : ''}
          </div>

          <div class="field-row">
            <div style="flex:1">
              <label class="field-label">归档解密密码（可选）</label>
              <div class="fluent-input"><input type="password" id="rm-arc-pw" value="${esc(m.password)}" placeholder="加密包或多密码分权限钥匙（留空也可连接后输入）" /></div>
            </div>
            <div style="flex:1">
              <label class="field-label">代理地址（可选，留空自动跟随系统代理）</label>
              <div class="fluent-input"><input type="text" id="rm-proxy" value="${esc(m.proxy)}" placeholder="留空自动读取系统代理（局域网/localhost 自动直连）" /></div>
            </div>
          </div>

          <div class="scope-hint">
            提示：本机没有 NAS 也可一键实测——在终端运行 <span class="mono">mizar serve &lt;归档目录或文件&gt;</span>，再将输出的地址（如 <span class="mono">http://127.0.0.1:8765/demo.mzb</span>）粘贴到上方即可实时观察节省了多少流量。
          </div>

          ${m.errorMsg ? `<div class="alert-err">${esc(m.errorMsg)}</div>` : ''}
        </div>
        <div class="modal-footer">
          <button class="btn-std" id="m-cancel">取消</button>
          <button class="btn-primary" id="rm-submit">${IC.globe(14)}<span>直读打开</span></button>
        </div>
      </div>
    `;

    const close = () => { state.modal = null; renderModal(); };
    const submit = () => {
      if (!m.url.trim()) { m.errorMsg = '请输入 http:// 或 https:// 归档直链 URL'; renderModal(); return; }
      m.errorMsg = null;
      doOpenRemote({
        url: m.url.trim(),
        password: m.password || null,
        httpUser: m.authMode === 'basic' ? m.httpUser : null,
        httpPass: m.authMode === 'basic' ? m.httpPass : null,
        httpToken: m.authMode === 'bearer' ? m.httpToken : null,
        proxy: m.proxy.trim() || null,
        reuseSessionAuth: false,
      });
    };
    backdrop.querySelector('#m-close')?.addEventListener('click', close);
    backdrop.querySelector('#m-cancel')?.addEventListener('click', close);
    backdrop.querySelector('#rm-url')?.addEventListener('input', (ev) => { m.url = ev.target.value; });
    backdrop.querySelector('#rm-url')?.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') submit(); });
    backdrop.querySelector('#rm-auth-none')?.addEventListener('change', () => { m.authMode = 'none'; renderModal(); });
    backdrop.querySelector('#rm-auth-basic')?.addEventListener('change', () => { m.authMode = 'basic'; renderModal(); });
    backdrop.querySelector('#rm-auth-bearer')?.addEventListener('change', () => { m.authMode = 'bearer'; renderModal(); });
    backdrop.querySelector('#rm-user')?.addEventListener('input', (ev) => { m.httpUser = ev.target.value; });
    backdrop.querySelector('#rm-pass')?.addEventListener('input', (ev) => { m.httpPass = ev.target.value; });
    backdrop.querySelector('#rm-token')?.addEventListener('input', (ev) => { m.httpToken = ev.target.value; });
    backdrop.querySelector('#rm-arc-pw')?.addEventListener('input', (ev) => { m.password = ev.target.value; });
    backdrop.querySelector('#rm-arc-pw')?.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') submit(); });
    backdrop.querySelector('#rm-proxy')?.addEventListener('input', (ev) => { m.proxy = ev.target.value; });
    backdrop.querySelector('#rm-submit')?.addEventListener('click', submit);
  }

  function renderPasswordModal(backdrop, m) {
    const name = m.targetPath.split(/[\\/]/).pop() || m.targetPath;
    backdrop.innerHTML = `
      <div class="modal-dialog compact">
        <div class="modal-header">
          <div class="modal-title">${esc(m.title || '输入密码解锁归档')}</div>
          <button class="btn-ghost btn-icon" id="m-close">✕</button>
        </div>
        <div class="modal-body">
          <div style="font-size:12.5px;color:var(--text-secondary)">
            目标归档：<span class="mono" style="color:var(--text-primary)">${esc(name)}</span>
          </div>
          ${m.hint ? `<div class="scope-hint">${esc(m.hint)}</div>` : ''}
          <div class="fluent-input">
            <input type="${m.showPassword ? 'text' : 'password'}" id="pw-input" value="${esc(m.password)}" placeholder="请输入归档密码或分域钥匙密码（回车确认）" />
            <button class="btn-ghost btn-sm" id="pw-toggle" style="height:24px">${m.showPassword ? '隐藏' : '显示'}</button>
          </div>
          ${m.errorMsg ? `<div class="alert-err">${esc(m.errorMsg)}</div>` : ''}
        </div>
        <div class="modal-footer">
          <button class="btn-std" id="m-cancel">取消</button>
          <button class="btn-primary" id="pw-submit">解锁</button>
        </div>
      </div>
    `;
    const close = () => { state.modal = null; renderModal(); };
    const submit = () => {
      if (!m.password) { m.errorMsg = '密码不能为空'; renderModal(); return; }
      const pw = m.password;
      if (m.mode === 'quick_extract') {
        doQuickExtract(m.targetPath, m.toSubfolder, pw);
      } else if (m.mode === 'open_remote') {
        doOpenRemote({ url: m.targetPath, password: pw, reuseSessionAuth: true });
      } else {
        doOpenArchive(m.targetPath, pw);
      }
    };
    backdrop.querySelector('#m-close')?.addEventListener('click', close);
    backdrop.querySelector('#m-cancel')?.addEventListener('click', close);
    backdrop.querySelector('#pw-toggle')?.addEventListener('click', () => {
      m.showPassword = !m.showPassword;
      renderModal();
      document.getElementById('pw-input')?.focus();
    });
    const inp = backdrop.querySelector('#pw-input');
    inp?.addEventListener('input', (ev) => { m.password = ev.target.value; });
    inp?.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') submit(); });
    backdrop.querySelector('#pw-submit')?.addEventListener('click', submit);
  }

  function renderTextPreviewModal(backdrop, m) {
    const d = m.data;
    backdrop.innerHTML = `
      <div class="modal-dialog xl">
        <div class="modal-header">
          <div class="modal-title mono">${esc(d.path)}</div>
          <div class="field-row">
            <button class="btn-std btn-sm" id="tp-extract">${IC.extract(13)}<span>单独提取</span></button>
            <button class="btn-ghost btn-icon" id="m-close">✕</button>
          </div>
        </div>
        <div class="modal-body" style="gap:8px">
          <div style="font-size:12px;color:var(--text-muted)">
            纯内存无痕解密预览（不写临时文件）· ${d.lines.length} 行 · 完整大小 ${esc(formatBytes(d.total_size))}${d.truncated ? ' · 仅按需读取前 512 KiB' : ''}
          </div>
          <div class="code-viewer mono" id="code-viewer">
            ${d.lines.map((line, idx) => {
              const ln = idx + 1;
              const hl = d.highlight_line === ln;
              return `<div class="code-line ${hl ? 'hl' : ''}" ${hl ? 'id="hl-line"' : ''}><span class="code-ln">${hl ? '▶ ' : ''}${ln}</span><span>${esc(line)}</span></div>`;
            }).join('')}
          </div>
        </div>
      </div>
    `;
    backdrop.querySelector('#m-close')?.addEventListener('click', () => { state.modal = null; renderModal(); });
    backdrop.querySelector('#tp-extract')?.addEventListener('click', () => doExtractSingle(d.path));
    setTimeout(() => {
      document.getElementById('hl-line')?.scrollIntoView({ block: 'center' });
    }, 10);
  }

  function renderImagePreviewModal(backdrop, m) {
    const d = m.data;
    const idx = m.siblings.indexOf(d.path);
    const hasPrev = idx > 0;
    const hasNext = idx >= 0 && idx < m.siblings.length - 1;
    const zoomLabel = m.zoom <= 0 ? '适应窗口' : `${Math.round(m.zoom * 100)}%`;
    const imgStyle = m.zoom > 0
      ? `width:${Math.round(d.width * m.zoom)}px;height:${Math.round(d.height * m.zoom)}px;max-width:none;max-height:none;`
      : '';

    backdrop.innerHTML = `
      <div class="modal-dialog xl">
        <div class="modal-header">
          <div class="modal-title mono">${esc(d.path)}</div>
          <div class="field-row">
            <span class="mono" style="font-size:12px;color:var(--text-muted)">${d.width} × ${d.height} · ${esc(formatBytes(d.file_bytes))}</span>
            <button class="btn-ghost btn-icon" id="m-close">✕</button>
          </div>
        </div>
        <div class="modal-body" style="gap:10px">
          <div class="summary-row" style="flex-wrap:wrap">
            <div class="field-row">
              <button class="btn-std btn-sm" id="im-prev" ${!hasPrev ? 'disabled' : ''}>← 上一张</button>
              <button class="btn-std btn-sm" id="im-next" ${!hasNext ? 'disabled' : ''}>下一张 →</button>
              ${idx >= 0 ? `<span class="mono" style="font-size:12px;color:var(--text-muted)">${idx + 1} / ${m.siblings.length}</span>` : ''}
            </div>
            <div class="field-row">
              <button class="btn-std btn-sm" id="im-zout">-</button>
              <button class="btn-std btn-sm mono" id="im-zfit">${zoomLabel}</button>
              <button class="btn-std btn-sm" id="im-zin">+</button>
              <span class="cmd-divider" style="height:16px"></span>
              <button class="btn-std btn-sm" id="im-native">${IC.ext(13)}<span>本机看图</span></button>
              <button class="btn-std btn-sm" id="im-extract">${IC.extract(13)}<span>提取</span></button>
            </div>
          </div>
          <div class="image-stage" id="im-stage">
            <img src="${d.data_uri}" alt="${esc(d.path)}" style="${imgStyle}" />
          </div>
        </div>
      </div>
    `;

    backdrop.querySelector('#m-close')?.addEventListener('click', () => { state.modal = null; renderModal(); });
    backdrop.querySelector('#im-prev')?.addEventListener('click', () => { if (hasPrev) doPreviewImage(m.siblings[idx - 1], m.siblings); });
    backdrop.querySelector('#im-next')?.addEventListener('click', () => { if (hasNext) doPreviewImage(m.siblings[idx + 1], m.siblings); });
    backdrop.querySelector('#im-zfit')?.addEventListener('click', () => { m.zoom = m.zoom === 0 ? 1.0 : 0; renderModal(); });
    backdrop.querySelector('#im-zin')?.addEventListener('click', () => { m.zoom = Math.min(4.0, (m.zoom || 1.0) * 1.25); renderModal(); });
    backdrop.querySelector('#im-zout')?.addEventListener('click', () => { m.zoom = Math.max(0.25, (m.zoom || 1.0) / 1.25); renderModal(); });
    backdrop.querySelector('#im-stage')?.addEventListener('wheel', (ev) => {
      if (ev.ctrlKey) {
        ev.preventDefault();
        m.zoom = ev.deltaY < 0 ? Math.min(4.0, (m.zoom || 1.0) * 1.15) : Math.max(0.25, (m.zoom || 1.0) / 1.15);
        renderModal();
      }
    }, { passive: false });
    backdrop.querySelector('#im-native')?.addEventListener('click', () => doOpenNative(d.path));
    backdrop.querySelector('#im-extract')?.addEventListener('click', () => doExtractSingle(d.path));
  }

  function renderHistoryModal(backdrop, m) {
    const maxV = m.snapshots.length;
    const isMulti = !!(state.archive && state.archive.is_multi_scope);
    const isRemote = !!(state.archive && state.archive.is_remote);
    const isSplit = !!(state.archive && (state.archive.volume_count || 1) > 1);
    const noCompact = isMulti || isRemote || isSplit;
    backdrop.innerHTML = `
      <div class="modal-dialog wide">
        <div class="modal-header">
          <div class="modal-title">历史快照与跨版本 Diff</div>
          <button class="btn-ghost btn-icon" id="m-close">✕</button>
        </div>
        <div class="modal-body">
          <div class="summary-row">
            <span style="color:var(--text-secondary);font-size:12.5px">${isRemote ? `共 ${maxV} 个快照（网络直读只读视图，支持远程时间旅行与跨版本 Diff）` : isSplit ? `共 ${maxV} 个快照（分卷直读只读视图，合卷后可整理瘦身）` : isMulti ? '多密码分权限归档为单快照安全容器（不支持尾部改写或跨版本重排）' : `共 ${maxV} 个不可变历史快照（尾部增量追加/移除，历史版本随时可回溯）`}</span>
            <button class="btn-std btn-sm" id="hist-compact" ${noCompact ? 'disabled' : ''} title="${isRemote ? '网络直读归档不支持远程瘦身重排' : isSplit ? '分卷归档请先合并为单包后再整理瘦身' : isMulti ? '多密码分权限归档暂不支持整理重排' : '清理已删除文件的死块与旧快照，物理缩小归档体积'}">整理瘦身（释放空间）</button>
          </div>

          <div class="snap-list">
            ${m.snapshots.map((s) => {
              const cur = s.version === m.activeVersion;
              return `
                <div class="snap-row">
                  <div class="field-row">
                    <span class="mono" style="font-weight:600;color:${cur ? 'var(--success)' : 'var(--text-primary)'}">${cur ? '● ' : '  '}v${s.version}</span>
                    <span class="mono" style="color:var(--text-secondary)">${s.file_count} 文件 · ${esc(formatBytes(s.raw_bytes))} · ${s.chunk_count} 块</span>
                  </div>
                  ${cur
                    ? `<span style="font-size:12px;color:var(--success);font-weight:500">当前浏览中</span>`
                    : `<button class="btn-std btn-sm" data-switch-ver="${s.version}">切换到此版本</button>`
                  }
                </div>
              `;
            }).join('')}
          </div>

          ${maxV >= 2 ? `
            <div class="field-row">
              <strong>版本差异对比：</strong>
              <select class="select-std mono" id="diff-from">
                ${m.snapshots.map((s) => `<option value="${s.version}" ${s.version === m.diffFrom ? 'selected' : ''}>v${s.version}</option>`).join('')}
              </select>
              <span>→</span>
              <select class="select-std mono" id="diff-to">
                ${m.snapshots.map((s) => `<option value="${s.version}" ${s.version === m.diffTo ? 'selected' : ''}>v${s.version}</option>`).join('')}
              </select>
              <span style="color:var(--text-muted);font-size:12px">共 ${m.diffs.length} 处变更</span>
            </div>
            <div class="diff-list">
              ${m.diffs.length === 0
                ? `<div style="padding:18px;text-align:center;color:var(--text-muted);font-size:12.5px">这两个版本之间文件完全一致</div>`
                : m.diffs.map((d) => {
                  const tag = d.kind === 'added' ? '+ 新增' : d.kind === 'modified' ? '~ 修改' : '- 删除';
                  const sz = d.kind === 'modified'
                    ? `${formatBytes(d.old_size || 0)} → ${formatBytes(d.new_size || 0)}`
                    : formatBytes((d.kind === 'removed' ? d.old_size : d.new_size) || 0);
                  return `
                    <div class="diff-row">
                      <div class="field-row" style="min-width:0">
                        <span class="diff-tag ${d.kind}">${tag}</span>
                        <span class="mono" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(d.path)}</span>
                      </div>
                      <span class="mono" style="color:var(--text-muted);flex-shrink:0">${esc(sz)}</span>
                    </div>
                  `;
                }).join('')
              }
            </div>
          ` : `<div style="color:var(--text-muted);font-size:12.5px">当前仅有 1 个快照（v1）。使用工具栏「追加」或「移除」后，即可在此对比版本变化、回溯旧版本或整理瘦身。</div>`}

          ${m.errorMsg ? `<div class="alert-err">${esc(m.errorMsg)}</div>` : ''}
        </div>
        <div class="modal-footer">
          <button class="btn-std" id="m-cancel">关闭</button>
        </div>
      </div>
    `;

    const close = () => { state.modal = null; renderModal(); };
    backdrop.querySelector('#m-close')?.addEventListener('click', close);
    backdrop.querySelector('#m-cancel')?.addEventListener('click', close);

    backdrop.querySelectorAll('[data-switch-ver]').forEach((b) => {
      b.addEventListener('click', async () => {
        const ver = Number(b.dataset.switchVer);
        try {
          state.archive = await invoke('switch_snapshot', { version: ver });
          state.mountedDrive = null;
          state.curDir = '';
          state.selected.clear();
          state.searchReport = null;
          m.activeVersion = ver;
          setStatus(
            ver === state.archive.total_snapshots
              ? `已切回最新快照 v${ver}`
              : `已切换到历史只读快照 v${ver}（支持浏览、搜索与回溯提取）`,
            'success'
          );
          renderAll();
        } catch (e) {
          m.errorMsg = parseErr(e).message;
          renderModal();
        }
      });
    });

    const recomputeDiff = async () => {
      try {
        m.diffs = await invoke('diff_snapshots', { fromVer: m.diffFrom, toVer: m.diffTo });
        m.errorMsg = null;
      } catch (e) {
        m.errorMsg = parseErr(e).message;
      }
      renderModal();
    };
    backdrop.querySelector('#diff-from')?.addEventListener('change', (ev) => { m.diffFrom = Number(ev.target.value); recomputeDiff(); });
    backdrop.querySelector('#diff-to')?.addEventListener('change', (ev) => { m.diffTo = Number(ev.target.value); recomputeDiff(); });

    backdrop.querySelector('#hist-compact')?.addEventListener('click', async () => {
      state.modal = null;
      state.busy = true;
      showProgressModal('正在整理瘦身并回收废弃空间');
      try {
        const res = await invoke('compact_archive');
        state.archive = res.archive;
        state.curDir = '';
        state.selected.clear();
        state.searchReport = null;
        setStatus(
          `整理瘦身完成：${formatBytes(res.old_archive_bytes)} → ${formatBytes(res.new_archive_bytes)}（释放 ${formatBytes(res.bytes_reclaimed)} · 直拷 ${res.chunks_kept_raw} / 重排 ${res.chunks_repacked} / 回收 ${res.chunks_dropped} 死块 · ${res.elapsed_ms} ms）`,
          'success'
        );
      } catch (e) {
        const err = parseErr(e);
        if (err.code === 'PASSWORD_REQUIRED') {
          openPasswordModal({ mode: 'open', targetPath: state.archive.path, errorMsg: '此归档已加密，请先输入密码解锁后再整理瘦身' });
        }
        setStatus(`整理瘦身失败：${err.message}`, 'error');
      } finally {
        state.busy = false;
        hideProgressModal();
        renderAll();
      }
    });
  }

  function renderInfoModal(backdrop, m) {
    const info = m.info;
    const ratio = info.raw_total > 0 ? ((info.archive_size / info.raw_total) * 100).toFixed(2) : '100.00';
    backdrop.innerHTML = `
      <div class="modal-dialog compact">
        <div class="modal-header">
          <div class="modal-title">归档属性</div>
          <button class="btn-ghost btn-icon" id="m-close">✕</button>
        </div>
        <div class="modal-body">
          <div class="info-grid">
            <div class="info-k">文件名</div><div class="info-v">${esc(info.name)}</div>
            <div class="info-k">${info.is_remote ? '网络地址' : '完整路径'}</div><div class="info-v mono">${esc(info.path)}</div>
            ${info.is_remote && info.remote_stats ? `<div class="info-k">网络直读统计</div><div class="info-v mono">仅下载 ${esc(formatBytes(info.remote_stats.bytes_downloaded))} / ${esc(formatBytes(info.remote_stats.total_size))}（节省 ${calcSavedPct(info.remote_stats)}% · ${info.remote_stats.requests} 次请求 · 缓存命中 ${info.remote_stats.cache_hits} 次）</div>` : ''}
            <div class="info-k">格式与挡位</div><div class="info-v">${esc(info.tier)}</div>
            ${(info.volume_count || 1) > 1 ? `<div class="info-k">分卷状态</div><div class="info-v mono">共 ${info.volume_count} 卷（免合并直读）</div>` : ''}
            ${info.mounted_drive ? `<div class="info-k">虚拟盘挂载</div><div class="info-v mono" style="color:var(--success)">${esc(info.mounted_drive)}（只读按需解密）</div>` : ''}
            <div class="info-k">加密保护</div><div class="info-v">${esc(info.encryption)}</div>
            ${info.is_multi_scope && info.access_label ? `
              <div class="info-k">当前钥匙</div><div class="info-v">${esc(info.access_label)}（${info.access_is_master ? '管理员主密钥 · 全部权限' : '受限分域钥匙'}）</div>
              <div class="info-k">授权范围</div><div class="info-v mono">${esc((info.access_scopes || []).join(', ') || '*')}</div>
            ` : ''}
            <div class="info-k">全文索引</div><div class="info-v">${info.has_index ? '已启用（免解压倒排索引）' : '未启用'}</div>
            <div class="info-k">文件总数</div><div class="info-v mono">${info.file_count}</div>
            ${info.kind === 'mizar' ? `<div class="info-k">数据块数</div><div class="info-v mono">${info.chunk_count}</div>` : ''}
            <div class="info-k">原始总大小</div><div class="info-v mono">${esc(formatBytes(info.raw_total))}</div>
            <div class="info-k">压缩包体积</div><div class="info-v mono">${esc(formatBytes(info.archive_size))}（${ratio}%）</div>
            ${info.kind === 'mizar' ? `<div class="info-k">历史快照</div><div class="info-v mono">当前 v${info.active_version} / 共 ${info.total_snapshots} 个</div>` : ''}
          </div>
        </div>
        <div class="modal-footer">
          <button class="btn-primary" id="m-ok">确定</button>
        </div>
      </div>
    `;
    const close = () => { state.modal = null; renderModal(); };
    backdrop.querySelector('#m-close')?.addEventListener('click', close);
    backdrop.querySelector('#m-ok')?.addEventListener('click', close);
  }

  function renderMultiSearchModal(backdrop, m) {
    const rep = m.report;
    backdrop.innerHTML = `
      <div class="modal-dialog xl">
        <div class="modal-header">
          <div class="modal-title">跨多包并行全局秒搜（纯文本 / Word / Excel / PPT / PDF）</div>
          <button class="btn-ghost btn-icon" id="m-close">✕</button>
        </div>
        <div class="modal-body" style="gap:10px">
          <div>
            <div class="summary-row" style="margin-bottom:6px">
              <span class="field-label" style="margin:0">搜索范围（包含 .mzf / .mzb / .mzx 或 .001 分卷的文件夹 / 归档）</span>
              <div class="field-row">
                <button class="btn-std btn-sm" id="ms-add-folder">+ 添加文件夹</button>
                <button class="btn-std btn-sm" id="ms-add-file">+ 添加归档</button>
                <button class="btn-ghost btn-sm" id="ms-clear-targets" ${m.targets.length === 0 ? 'disabled' : ''}>清空</button>
              </div>
            </div>
            <div class="input-list" style="max-height:84px">
              ${m.targets.length === 0
                ? `<div style="padding:10px;text-align:center;color:var(--text-muted);font-size:12px">请先添加至少一个包含归档的文件夹或压缩包</div>`
                : m.targets.map((t, i) => `
                  <div class="input-list-item">
                    <span class="mono" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(t)}">${esc(t)}</span>
                    <button class="btn-ghost btn-sm" data-ms-rm="${i}" style="height:22px">移除</button>
                  </div>
                `).join('')
              }
            </div>
          </div>

          <div class="field-row" style="flex-wrap:wrap">
            <div class="fluent-input" style="flex:1;min-width:220px">
              <span style="color:var(--text-muted);display:inline-flex">${IC.search(14)}</span>
              <input type="text" id="ms-query" value="${esc(m.query)}" placeholder="输入关键词或正则表达式（回车立即跨包秒搜）" />
            </div>
            <div class="fluent-input" style="flex:0 0 210px">
              <input type="password" id="ms-pws" value="${esc(m.passwordsText)}" placeholder="可选密码（多个用逗号分隔）" />
            </div>
            <button class="btn-primary" id="ms-run" ${m.searching ? 'disabled' : ''}>${IC.search(14)}<span>${m.searching ? '搜索中...' : '跨包秒搜'}</span></button>
          </div>

          <div class="field-row" style="gap:14px;flex-wrap:wrap">
            <label class="check-line"><input type="checkbox" id="ms-recursive" ${m.recursive ? 'checked' : ''} />递归扫描子目录</label>
            <label class="check-line"><input type="checkbox" id="ms-regex" ${m.regex ? 'checked' : ''} />正则表达式 (.*)</label>
            <label class="check-line"><input type="checkbox" id="ms-case" ${!m.icase ? 'checked' : ''} />区分大小写 (Aa)</label>
          </div>

          ${m.errorMsg ? `<div class="alert-err">${esc(m.errorMsg)}</div>` : ''}

          ${rep ? `
            <div class="banner-bar" style="border-radius:6px;border:1px solid var(--border-hairline)">
              <span>发现 <strong>${rep.archives_discovered}</strong> 个归档 · 已搜 <strong>${rep.archives_searched}</strong> 个 · 命中 <strong>${rep.archives_matched}</strong> 个归档共 <strong>${rep.hits.length}</strong> 处${rep.archives_skipped_locked > 0 ? ` · 跳过 ${rep.archives_skipped_locked} 个未解锁加密包` : ''} · 仅扫 ${rep.candidate_chunks}/${rep.total_chunks} 块 · <span class="mono">${rep.elapsed_ms} ms</span></span>
            </div>
            <div class="multi-search-list">
              ${rep.hits.length === 0
                ? `<div style="padding:26px;text-align:center;color:var(--text-muted);font-size:12.5px">未在所选范围内命中任何匹配正文</div>`
                : rep.hits.map((h, i) => `
                  <div class="multi-hit-row" data-ms-hit="${i}">
                    <div class="multi-hit-arc mono" title="${esc(h.archive_path)}">${esc(h.archive_name)}</div>
                    <div class="cell-name">
                      ${fileIcon(h.file_kind, 15)}
                      <span class="cell-name-text mono" title="${esc(h.path)}">${esc(h.path)}</span>
                    </div>
                    <div class="cell-line mono">:${h.line_number}</div>
                    <div class="cell-snippet mono" title="${esc(h.line_text)}">${highlightSnippet(h.line_text, rep.query, m.regex, m.icase)}</div>
                    <div class="cell-actions">
                      <button class="row-act" data-ms-open="${i}">打开</button>
                    </div>
                  </div>
                `).join('')
              }
            </div>
          ` : `<div style="flex:1;display:flex;align-items:center;justify-content:center;color:var(--text-muted);font-size:12.5px">选择包含压缩包的文件夹并输入关键词，Mizar 将并行读取倒排索引实现毫秒级跨包全文检索。</div>`}
        </div>
        <div class="modal-footer">
          <button class="btn-std" id="m-cancel">关闭</button>
        </div>
      </div>
    `;

    const close = () => { state.modal = null; renderModal(); };
    backdrop.querySelector('#m-close')?.addEventListener('click', close);
    backdrop.querySelector('#m-cancel')?.addEventListener('click', close);
    backdrop.querySelector('#ms-add-folder')?.addEventListener('click', async () => {
      const dir = await invoke('pick_pack_folder');
      if (dir && !m.targets.includes(dir)) {
        m.targets.push(dir);
        renderModal();
      }
    });
    backdrop.querySelector('#ms-add-file')?.addEventListener('click', async () => {
      const picked = await invoke('pick_open_archive');
      if (picked && !m.targets.includes(picked)) {
        m.targets.push(picked);
        renderModal();
      }
    });
    backdrop.querySelector('#ms-clear-targets')?.addEventListener('click', () => {
      m.targets = [];
      renderModal();
    });
    backdrop.querySelectorAll('[data-ms-rm]').forEach((b) => {
      b.addEventListener('click', () => {
        m.targets.splice(Number(b.dataset.msRm), 1);
        renderModal();
      });
    });
    backdrop.querySelector('#ms-query')?.addEventListener('input', (ev) => { m.query = ev.target.value; });
    backdrop.querySelector('#ms-pws')?.addEventListener('input', (ev) => { m.passwordsText = ev.target.value; });
    backdrop.querySelector('#ms-recursive')?.addEventListener('change', (ev) => { m.recursive = ev.target.checked; });
    backdrop.querySelector('#ms-regex')?.addEventListener('change', (ev) => { m.regex = ev.target.checked; });
    backdrop.querySelector('#ms-case')?.addEventListener('change', (ev) => { m.icase = !ev.target.checked; });

    const runSearch = async () => {
      if (m.targets.length === 0) { m.errorMsg = '请先添加至少一个文件夹或归档'; renderModal(); return; }
      if (!m.query.trim()) { m.errorMsg = '请输入搜索关键词'; renderModal(); return; }
      m.errorMsg = null;
      m.searching = true;
      renderModal();
      try {
        const passwords = m.passwordsText
          .split(/[,，\n]/)
          .map((s) => s.trim())
          .filter(Boolean);
        m.report = await invoke('multi_search_archives', {
          targets: m.targets,
          query: m.query.trim(),
          regex: m.regex,
          caseInsensitive: m.icase,
          recursive: m.recursive,
          passwords,
        });
        setStatus(
          `跨包秒搜「${m.query.trim()}」完成：在 ${m.report.archives_searched} 个归档中命中 ${m.report.hits.length} 处（${m.report.elapsed_ms} ms）`,
          'success'
        );
      } catch (e) {
        m.errorMsg = parseErr(e).message;
      } finally {
        m.searching = false;
        if (state.modal === m) renderModal();
      }
    };
    backdrop.querySelector('#ms-run')?.addEventListener('click', runSearch);
    backdrop.querySelector('#ms-query')?.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') runSearch(); });

    if (rep && rep.hits.length > 0) {
      const openHit = async (hit) => {
        if (!hit) return;
        const pws = m.passwordsText.split(/[,，\n]/).map((s) => s.trim()).filter(Boolean);
        state.modal = null;
        renderModal();
        let matchedPw = null;
        if (pws.length > 0) {
          for (const candidate of [null, ...pws]) {
            try {
              const arc = await invoke('open_archive', { path: hit.archive_path, password: candidate });
              state.archive = arc;
              state.mountedDrive = null;
              state.curDir = '';
              state.expandedDirs = new Set(['']);
              state.selected.clear();
              state.focusedKey = null;
              state.searchQuery = '';
              state.searchReport = null;
              state.searchContent = arc.kind === 'mizar';
              recordRecent(arc);
              renderAll();
              matchedPw = true;
              break;
            } catch {}
          }
        }
        if (!matchedPw) {
          await doOpenArchive(hit.archive_path, pws[0] || null);
        }
        if (state.archive && state.archive.path === hit.archive_path) {
          if (hit.is_native_doc) {
            await doOpenNative(hit.path);
          } else {
            await doPreviewText(hit.path, hit.line_number);
          }
        }
      };
      backdrop.querySelectorAll('[data-ms-open]').forEach((b) => {
        b.addEventListener('click', () => openHit(rep.hits[Number(b.dataset.msOpen)]));
      });
      backdrop.querySelectorAll('[data-ms-hit]').forEach((row) => {
        row.addEventListener('dblclick', () => openHit(rep.hits[Number(row.dataset.msHit)]));
      });
    }
  }

  function renderKeysModal(backdrop, m) {
    const arc = state.archive;
    if (!arc) { state.modal = null; renderModal(); return; }
    const isMulti = !!arc.is_multi_scope;
    const isSplit = (arc.volume_count || 1) > 1;
    const isRemote = !!arc.is_remote;
    const canModify = !isRemote && !isSplit;
    const ov = m.overview;

    const slotsHtml = ov ? `
      <div class="key-slot-list">
        ${ov.slots.map((s) => `
          <div class="key-slot-card">
            <div class="summary-row" style="flex-wrap:wrap">
              <div class="field-row">
                <span class="key-badge ${s.is_master ? 'master' : ''}">${s.is_master ? '管理员主密钥' : `槽位 #${s.slot_id}`}</span>
                <strong>${esc(s.label)}</strong>
              </div>
              <div class="field-row">
                ${!s.is_master ? `<button class="btn-std btn-sm" data-kr-reset-open="${s.slot_id}">重置密码</button>` : ''}
                ${!s.is_master ? `<button class="btn-ghost btn-sm danger" data-kr-revoke="${s.slot_id}">撤销</button>` : ''}
              </div>
            </div>
            <div class="scope-hint mono">授权范围：${esc(s.is_master ? '*（全部隔离加密域）' : (s.scopes.join('、') || '—'))}</div>
            ${m.resetSlotId === s.slot_id ? `
              <div class="field-row">
                <div class="fluent-input" style="flex:1;height:28px">
                  <input type="password" id="kr-reset-pw" value="${esc(m.resetPw)}" placeholder="输入该钥匙的新密码" />
                </div>
                <button class="btn-primary btn-sm" id="kr-reset-confirm">0.1 秒重置</button>
                <button class="btn-ghost btn-sm" id="kr-reset-cancel">取消</button>
              </div>
            ` : ''}
          </div>
        `).join('')}
      </div>

      <div class="field-box" style="margin-top:4px">
        <span class="field-label" style="margin:0">+ 0.1 秒签发新分域钥匙（零数据重压）</span>
        <div class="field-row">
          <div class="fluent-input" style="flex:0 0 156px">
            <input type="text" id="kr-add-label" value="${esc(m.addLabel)}" placeholder="角色名（如 审计组）" />
          </div>
          <div class="fluent-input" style="flex:1">
            <input type="password" id="kr-add-pw" value="${esc(m.addPw)}" placeholder="该角色专属独立密码" />
          </div>
        </div>
        ${ov.compartments && ov.compartments.length > 0 ? `
          <div>
            <div class="summary-row" style="margin-bottom:5px">
              <span class="scope-chips-label">点选该钥匙可见的目录 / 文件（支持多选）：</span>
              <button type="button" class="btn-ghost btn-sm" id="kr-toggle-all" style="height:22px;color:var(--text-muted)">${m.addSelectedDomains.length === ov.compartments.length ? '取消全选' : '全选'}</button>
            </div>
            <div class="scope-pick-list">
              ${ov.compartments.map((c) => {
                const sel = m.addSelectedDomains.includes(c.domain_id);
                const list = (c.display_scopes && c.display_scopes.length > 0) ? c.display_scopes : (c.top_prefixes || []);
                const labelText = list.join('、') || `目录组 #${c.domain_id}`;
                const isSingleFile = list.length === 1 && !list[0].endsWith('/') && c.file_count === 1;
                return `
                  <button type="button" class="scope-pick-row ${sel ? 'selected' : ''}" data-kr-dom="${c.domain_id}" title="${esc(list.join(', '))}">
                    <span class="scope-pick-row-left">
                      <span class="chk-btn ${sel ? 'checked' : ''}">${sel ? IC.check() : ''}</span>
                      ${fileIcon(isSingleFile ? 'text' : 'folder', 15)}
                      <span class="scope-pick-path mono">${esc(labelText)}</span>
                    </span>
                    <span class="mono" style="font-size:11.5px;color:var(--text-muted);flex-shrink:0">${c.file_count} 个文件</span>
                  </button>
                `;
              }).join('')}
            </div>
          </div>
        ` : ''}
        <div style="display:flex;justify-content:flex-end">
          <button class="btn-primary btn-sm" id="kr-add-submit">0.1 秒新增钥匙${m.addSelectedDomains.length > 0 ? `（已选 ${m.addSelectedDomains.length} 项）` : ''}</button>
        </div>
      </div>
    ` : '';

    backdrop.innerHTML = `
      <div class="modal-dialog ${isMulti ? 'wide' : 'compact'}">
        <div class="modal-header">
          <div class="modal-title">${isMulti ? '多密码分权限 · 钥匙环热管理与 0.1 秒换密' : '极速修改归档密码'}</div>
          <button class="btn-ghost btn-icon" id="m-close">✕</button>
        </div>
        <div class="modal-body">
          ${isMulti ? `
            <div class="summary-row">
              <span style="font-size:12.5px;color:var(--text-secondary)">当前视角：<strong style="color:var(--text-primary)">${esc(arc.access_label || '已解锁')}</strong>${arc.access_is_master ? '（管理员主密钥）' : '（受限分域钥匙）'}</span>
              <button class="btn-std btn-sm" id="kr-switch-key">${IC.key(13)}<span>切换其他钥匙</span></button>
            </div>
          ` : ''}

          ${!canModify ? `<div class="alert-err">${isRemote ? '网络直读归档为只读视图，不支持远程修改密码或钥匙环。' : '分卷归档暂不支持原地改密，请先点击「合并分卷」后再操作。'}</div>` : `
            <div class="field-box">
              <span class="field-label" style="margin:0">${isMulti ? '修改当前钥匙密码（仅重写 4 KB 尾部钥匙环，约 0.1 秒）' : '修改归档密码（免解压重压，流式更换 AEAD 密钥与盐值）'}</span>
              <div class="fluent-input">
                <input type="password" id="kr-old-pw" value="${esc(m.oldPw)}" placeholder="原密码（留空则自动复用当前已解锁密码）" />
              </div>
              <div class="field-row">
                <div class="fluent-input" style="flex:1"><input type="password" id="kr-new-pw" value="${esc(m.newPw)}" placeholder="输入新密码" /></div>
                <div class="fluent-input" style="flex:1"><input type="password" id="kr-new-pw2" value="${esc(m.newPw2)}" placeholder="再次确认新密码" /></div>
              </div>
              <div style="display:flex;justify-content:flex-end">
                <button class="btn-primary btn-sm" id="kr-passwd-submit">${isMulti ? '0.1 秒更换密码' : '立即更换密码'}</button>
              </div>
            </div>

            ${isMulti ? `
              <div style="display:flex;flex-direction:column;gap:8px">
                <span class="field-label" style="margin:0">管理员钥匙环管理（增 / 删 / 重置分域钥匙）</span>
                ${m.loadingOverview
                  ? `<div class="scope-hint">正在校验主密钥并加载钥匙环清单...</div>`
                  : ov
                    ? slotsHtml
                    : `
                      <div class="field-row">
                        <div class="fluent-input" style="flex:1">
                          <input type="password" id="kr-master-pw" value="${esc(m.masterPwInput)}" placeholder="输入管理员主密码以加载全部钥匙槽位" />
                        </div>
                        <button class="btn-std" id="kr-load-master">验证加载</button>
                      </div>
                    `
                }
              </div>
            ` : ''}
          `}

          ${m.errorMsg ? `<div class="alert-err">${esc(m.errorMsg)}</div>` : ''}
          ${m.okMsg ? `<div class="alert-ok"><span>${esc(m.okMsg)}</span></div>` : ''}
        </div>
        <div class="modal-footer">
          <button class="btn-std" id="m-cancel">关闭</button>
        </div>
      </div>
    `;

    const close = () => { state.modal = null; renderModal(); };
    backdrop.querySelector('#m-close')?.addEventListener('click', close);
    backdrop.querySelector('#m-cancel')?.addEventListener('click', close);
    backdrop.querySelector('#kr-switch-key')?.addEventListener('click', () => {
      openPasswordModal({
        mode: arc.is_remote ? 'open_remote' : 'open',
        title: '切换分权限钥匙',
        hint: '输入管理员主密码或其他部门的专属密码，即可立即切换查看对应的加密权限域。',
        targetPath: arc.path,
        errorMsg: null,
      });
    });

    backdrop.querySelector('#kr-old-pw')?.addEventListener('input', (ev) => { m.oldPw = ev.target.value; });
    backdrop.querySelector('#kr-new-pw')?.addEventListener('input', (ev) => { m.newPw = ev.target.value; });
    backdrop.querySelector('#kr-new-pw2')?.addEventListener('input', (ev) => { m.newPw2 = ev.target.value; });
    backdrop.querySelector('#kr-master-pw')?.addEventListener('input', (ev) => { m.masterPwInput = ev.target.value; });

    const refreshOverview = async () => {
      const mpw = m.masterPwInput || null;
      m.loadingOverview = true;
      renderModal();
      try {
        m.overview = await invoke('list_archive_keys', { masterPassword: mpw });
        m.errorMsg = null;
      } catch (e) {
        m.errorMsg = parseErr(e).message;
      } finally {
        m.loadingOverview = false;
        if (state.modal === m) renderModal();
      }
    };
    backdrop.querySelector('#kr-load-master')?.addEventListener('click', refreshOverview);
    backdrop.querySelector('#kr-master-pw')?.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') refreshOverview(); });

    backdrop.querySelector('#kr-passwd-submit')?.addEventListener('click', async () => {
      if (!m.newPw) { m.errorMsg = '新密码不能为空'; renderModal(); return; }
      if (m.newPw !== m.newPw2) { m.errorMsg = '两次输入的新密码不一致'; renderModal(); return; }
      m.errorMsg = null;
      m.okMsg = null;
      state.busy = true;
      showProgressModal(isMulti ? '正在 0.1 秒重写尾部钥匙环' : '正在流式更换 AEAD 加密密钥');
      try {
        const res = await invoke('change_archive_password', {
          oldPassword: m.oldPw || null,
          newPassword: m.newPw,
        });
        state.mountedDrive = null;
        if (arc.access_is_master && m.masterPwInput) {
          m.masterPwInput = m.newPw;
        }
        m.oldPw = '';
        m.newPw = '';
        m.newPw2 = '';
        const modeTxt = res.zero_data_rewrite ? '零数据重写' : '免重压流式换密';
        m.okMsg = `密码更换成功（${modeTxt} · 耗时 ${res.elapsed_ms} ms）`;
        setStatus(m.okMsg, 'success');
      } catch (e) {
        m.errorMsg = parseErr(e).message;
        setStatus(`更换密码失败：${m.errorMsg}`, 'error');
      } finally {
        state.busy = false;
        hideProgressModal();
        renderAll();
      }
    });

    backdrop.querySelectorAll('[data-kr-reset-open]').forEach((b) => {
      b.addEventListener('click', () => {
        m.resetSlotId = Number(b.dataset.krResetOpen);
        m.resetPw = '';
        m.errorMsg = null;
        renderModal();
        setTimeout(() => document.getElementById('kr-reset-pw')?.focus(), 10);
      });
    });
    backdrop.querySelector('#kr-reset-pw')?.addEventListener('input', (ev) => { m.resetPw = ev.target.value; });
    backdrop.querySelector('#kr-reset-cancel')?.addEventListener('click', () => { m.resetSlotId = null; m.resetPw = ''; renderModal(); });
    backdrop.querySelector('#kr-reset-confirm')?.addEventListener('click', async () => {
      if (!m.resetPw) { m.errorMsg = '重置的新密码不能为空'; renderModal(); return; }
      try {
        const res = await invoke('reset_archive_key_password', {
          masterPassword: m.masterPwInput || null,
          slotId: m.resetSlotId,
          newPassword: m.resetPw,
        });
        m.resetSlotId = null;
        m.resetPw = '';
        m.errorMsg = null;
        m.okMsg = `已 0.1 秒重置分域钥匙密码（耗时 ${res.elapsed_ms} ms，零数据重压）`;
        setStatus(m.okMsg, 'success');
        await refreshOverview();
      } catch (e) {
        m.errorMsg = parseErr(e).message;
        renderModal();
      }
    });

    backdrop.querySelectorAll('[data-kr-revoke]').forEach((b) => {
      b.addEventListener('click', async () => {
        const slotId = Number(b.dataset.krRevoke);
        try {
          const res = await invoke('revoke_archive_key', {
            masterPassword: m.masterPwInput || null,
            slotId,
          });
          m.errorMsg = null;
          m.okMsg = `已撤销槽位 #${slotId} 并物理擦除尾部旧钥匙字节（剩余 ${res.slot_count} 把钥匙 · ${res.elapsed_ms} ms）`;
          setStatus(m.okMsg, 'success');
          await refreshOverview();
        } catch (e) {
          m.errorMsg = parseErr(e).message;
          renderModal();
        }
      });
    });

    backdrop.querySelector('#kr-add-label')?.addEventListener('input', (ev) => { m.addLabel = ev.target.value; });
    backdrop.querySelector('#kr-add-pw')?.addEventListener('input', (ev) => { m.addPw = ev.target.value; });
    backdrop.querySelector('#kr-toggle-all')?.addEventListener('click', () => {
      if (!ov || !ov.compartments) return;
      if (m.addSelectedDomains.length === ov.compartments.length) {
        m.addSelectedDomains = [];
      } else {
        m.addSelectedDomains = ov.compartments.map((c) => c.domain_id);
      }
      renderModal();
    });
    backdrop.querySelectorAll('[data-kr-dom]').forEach((b) => {
      b.addEventListener('click', () => {
        const did = Number(b.dataset.krDom);
        const pos = m.addSelectedDomains.indexOf(did);
        if (pos >= 0) m.addSelectedDomains.splice(pos, 1);
        else m.addSelectedDomains.push(did);
        renderModal();
      });
    });
    backdrop.querySelector('#kr-add-submit')?.addEventListener('click', async () => {
      const label = m.addLabel.trim() || '新分域钥匙';
      if (!m.addPw) { m.errorMsg = '请输入新分域钥匙的独立密码'; renderModal(); return; }
      const domainIds = Array.from(new Set(m.addSelectedDomains));
      if (domainIds.length === 0) { m.errorMsg = '请先点选至少一个授权目录 / 文件'; renderModal(); return; }
      try {
        const res = await invoke('add_archive_key', {
          masterPassword: m.masterPwInput || null,
          label,
          password: m.addPw,
          scopes: null,
          domainIds,
        });
        m.addLabel = '';
        m.addPw = '';
        m.addSelectedDomains = [];
        m.errorMsg = null;
        m.okMsg = `已 0.1 秒签发新钥匙「${label}」（共 ${res.slot_count} 把钥匙 · 耗时 ${res.elapsed_ms} ms，零数据重压）`;
        setStatus(m.okMsg, 'success');
        await refreshOverview();
      } catch (e) {
        m.errorMsg = parseErr(e).message;
        renderModal();
      }
    });
  }

  function renderSplitModal(backdrop, m) {
    const arc = state.archive;
    if (!arc) { state.modal = null; renderModal(); return; }
    backdrop.innerHTML = `
      <div class="modal-dialog compact">
        <div class="modal-header">
          <div class="modal-title">智能分卷（切分为 .part001..N）</div>
          <button class="btn-ghost btn-icon" id="m-close">✕</button>
        </div>
        <div class="modal-body">
          <div class="scope-hint">
            目标归档：<span class="mono" style="color:var(--text-primary)">${esc(arc.name)}</span>（${esc(formatBytes(arc.archive_size))}）<br/>
            切分后的 <span class="mono">.part001 .. .part00N</span> 每一卷均保留 Mizar 专属后缀与图标，支持<strong>双击任意分卷免合并直接浏览、全文秒搜、提取与挂载虚拟盘</strong>。
          </div>

          <div>
            <label class="field-label">单卷体积上限</label>
            <div class="field-row">
              <select class="select-std" id="sp-preset" style="height:32px;flex:1">
                <option value="50M" ${m.preset === '50M' ? 'selected' : ''}>50 MiB / 卷 · 邮箱附件</option>
                <option value="190M" ${m.preset === '190M' ? 'selected' : ''}>190 MiB / 卷 · 微信 / 聊天传输</option>
                <option value="1900M" ${m.preset === '1900M' ? 'selected' : ''}>1.9 GiB / 卷 · GitHub Release</option>
                <option value="3900M" ${m.preset === '3900M' ? 'selected' : ''}>3.9 GiB / 卷 · FAT32 U 盘</option>
                <option value="custom" ${m.preset === 'custom' ? 'selected' : ''}>自定义大小...</option>
              </select>
              ${m.preset === 'custom' ? `<div class="fluent-input" style="flex:1"><input type="text" id="sp-custom" value="${esc(m.custom)}" placeholder="如 10M / 200M / 1G" /></div>` : ''}
            </div>
          </div>

          <label class="check-line">
            <input type="checkbox" id="sp-keep" ${m.keepOriginal ? 'checked' : ''} />
            <span>分卷完成后保留原单个归档文件</span>
          </label>

          ${m.errorMsg ? `<div class="alert-err">${esc(m.errorMsg)}</div>` : ''}
          ${m.result ? `
            <div class="alert-ok" style="flex-direction:column;align-items:stretch;gap:8px">
              <div class="summary-row">
                <span>切分完成：共 <strong>${m.result.part_paths.length}</strong> 卷（耗时 ${m.result.elapsed_ms} ms）</span>
                <button class="btn-primary btn-sm" id="sp-open-first">免合并直读分卷 1</button>
              </div>
              <div class="mono" style="font-size:11.5px;color:var(--text-secondary);max-height:90px;overflow-y:auto">
                ${m.result.part_paths.map((p) => `<div>${esc(p.split(/[\\/]/).pop() || p)}</div>`).join('')}
              </div>
            </div>
          ` : ''}
        </div>
        <div class="modal-footer">
          <button class="btn-std" id="m-cancel">关闭</button>
          <button class="btn-primary" id="sp-submit">${IC.split(14)}<span>开始分卷</span></button>
        </div>
      </div>
    `;

    const close = () => { state.modal = null; renderModal(); };
    backdrop.querySelector('#m-close')?.addEventListener('click', close);
    backdrop.querySelector('#m-cancel')?.addEventListener('click', close);
    backdrop.querySelector('#sp-preset')?.addEventListener('change', (ev) => { m.preset = ev.target.value; renderModal(); });
    backdrop.querySelector('#sp-custom')?.addEventListener('input', (ev) => { m.custom = ev.target.value; });
    backdrop.querySelector('#sp-keep')?.addEventListener('change', (ev) => { m.keepOriginal = ev.target.checked; });
    backdrop.querySelector('#sp-open-first')?.addEventListener('click', () => {
      const first = m.result && m.result.part_paths[0];
      state.modal = null;
      renderModal();
      if (first) doOpenArchive(first, null);
    });
    backdrop.querySelector('#sp-submit')?.addEventListener('click', async () => {
      const spec = m.preset === 'custom' ? m.custom.trim() : m.preset;
      if (!spec) { m.errorMsg = '请输入自定义单卷大小（如 50M、500M、1G）'; renderModal(); return; }
      m.errorMsg = null;
      m.result = null;
      state.busy = true;
      showProgressModal('正在智能切分分卷');
      try {
        const res = await invoke('split_current_archive', { sizeSpec: spec, keepOriginal: m.keepOriginal });
        if (!m.keepOriginal) {
          state.mountedDrive = null;
          state.archive = null;
        }
        m.result = res;
        setStatus(`智能分卷完成：已切分为 ${res.part_paths.length} 卷（共 ${formatBytes(res.total_bytes)} · ${res.elapsed_ms} ms）`, 'success');
      } catch (e) {
        m.errorMsg = parseErr(e).message;
        setStatus(`智能分卷失败：${m.errorMsg}`, 'error');
      } finally {
        state.busy = false;
        hideProgressModal();
        renderAll();
      }
    });
  }

  function renderMountPickModal(backdrop, m) {
    backdrop.innerHTML = `
      <div class="modal-dialog compact">
        <div class="modal-header">
          <div class="modal-title">挂载为 Windows 只读虚拟盘（免驱零解压）</div>
          <button class="btn-ghost btn-icon" id="m-close">✕</button>
        </div>
        <div class="modal-body">
          <div class="scope-hint">
            使用 Windows 内置云文件过滤引擎（无需管理员权限、无需安装第三方驱动），仅在外部程序实际读取文件时才按块内存解密，不占硬盘解压空间。
          </div>
          <div>
            <label class="field-label">选择空闲盘符</label>
            <div class="drive-grid">
              ${m.drives.map((d) => `
                <button type="button" class="drive-pill mono ${m.selected === d ? 'selected' : ''}" data-drv="${esc(d)}">${esc(d)}:</button>
              `).join('')}
            </div>
          </div>
          ${m.errorMsg ? `<div class="alert-err">${esc(m.errorMsg)}</div>` : ''}
        </div>
        <div class="modal-footer">
          <button class="btn-std" id="m-cancel">取消</button>
          <button class="btn-primary" id="mp-submit" ${!m.selected ? 'disabled' : ''}>${IC.drive(14)}<span>挂载到 ${esc(m.selected || 'M')}:\\</span></button>
        </div>
      </div>
    `;
    const close = () => { state.modal = null; renderModal(); };
    backdrop.querySelector('#m-close')?.addEventListener('click', close);
    backdrop.querySelector('#m-cancel')?.addEventListener('click', close);
    backdrop.querySelectorAll('[data-drv]').forEach((b) => {
      b.addEventListener('click', () => { m.selected = b.dataset.drv; renderModal(); });
    });
    backdrop.querySelector('#mp-submit')?.addEventListener('click', () => {
      if (m.selected) doMountDrive(m.selected);
    });
  }

  function renderAll() {
    renderCommandBar();
    renderNavBar();
    renderWorkspace();
    renderStatus();
    renderModal();
  }

  /* ---------------- Global Events & Startup ---------------- */

  document.addEventListener('click', () => hideContextMenu());
  document.addEventListener('keydown', (ev) => {
    const tag = (ev.target && ev.target.tagName) || '';
    const typing = tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT';

    if (ev.key === 'Escape') {
      hideContextMenu();
      if (state.modal && !state.progress) {
        state.modal = null;
        renderModal();
      } else if (state.searchQuery) {
        clearSearch();
      }
      return;
    }

    if (state.modal && state.modal.type === 'image_preview') {
      const idx = state.modal.siblings.indexOf(state.modal.data.path);
      if (ev.key === 'ArrowLeft' && idx > 0) {
        doPreviewImage(state.modal.siblings[idx - 1], state.modal.siblings);
      } else if (ev.key === 'ArrowRight' && idx >= 0 && idx < state.modal.siblings.length - 1) {
        doPreviewImage(state.modal.siblings[idx + 1], state.modal.siblings);
      }
      return;
    }

    if (ev.ctrlKey && !ev.altKey) {
      const k = ev.key.toLowerCase();
      if (k === 'o') { ev.preventDefault(); doPickAndOpen(); }
      else if (k === 'n') { ev.preventDefault(); openPackModal([]); }
      else if (k === 'f' && state.archive) {
        ev.preventDefault();
        const s = document.getElementById('search-input');
        if (s) { s.focus(); s.select(); }
      }
    } else if (ev.key === 'Backspace' && !typing && !state.modal && state.curDir) {
      ev.preventDefault();
      goUpDir();
    }
  });

  async function boot() {
    document.getElementById('drop-icon').innerHTML = IC.open(36);
    await applyTheme(state.theme);

    await listen('mizar-progress', (ev) => {
      if (state.progress && ev.payload) {
        state.progress = ev.payload;
        renderModal();
      }
    });

    const dropOverlay = document.getElementById('drop-overlay');
    await listen('mizar-drag-drop', async (ev) => {
      const p = ev.payload;
      if (!p) return;
      if (p.kind === 'over') {
        dropOverlay.classList.remove('hidden');
      } else if (p.kind === 'leave') {
        dropOverlay.classList.add('hidden');
      } else if (p.kind === 'drop') {
        dropOverlay.classList.add('hidden');
        if (state.busy || !p.paths || p.paths.length === 0) return;
        const packOpen = state.modal && state.modal.type === 'pack';
        if (!packOpen && p.paths.length === 1) {
          const isArc = await invoke('is_supported_archive_path', { path: p.paths[0] });
          if (isArc) {
            await doOpenArchive(p.paths[0], null);
            return;
          }
        }
        if (packOpen) {
          for (const item of p.paths) {
            if (!state.modal.inputs.includes(item)) state.modal.inputs.push(item);
          }
          if (!state.modal.outputPath && state.modal.inputs.length > 0) {
            state.modal.outputPath = await invoke('default_pack_output', {
              firstInput: state.modal.inputs[0],
              tier: state.modal.tier,
            });
          }
          await refreshPackScopeCandidates(state.modal);
          renderModal();
        } else {
          await openPackModal(p.paths);
        }
      }
    });

    try {
      const init = await invoke('get_init_state');
      state.previewPaneEnabled = !!init.preview_pane_enabled;
      state.version = init.version || '0.2.0';
      renderAll();

      const st = init.startup;
      if (st && st.kind === 'open') {
        if (/^https?:\/\//i.test(st.path)) {
          await doOpenRemote({ url: st.path });
        } else {
          await doOpenArchive(st.path, null);
        }
      } else if (st && st.kind === 'pack_dialog') {
        const list = Array.isArray(st.paths) ? st.paths : (st.path ? [st.path] : []);
        await openPackModal(list);
      } else if (st && st.kind === 'quick_pack') {
        await doQuickPack(st.tier, st.target);
      } else if (st && st.kind === 'quick_pack_legacy') {
        await doQuickPackLegacy(st.format, st.target);
      } else if (st && st.kind === 'quick_extract') {
        await doQuickExtract(st.archive, st.to_subfolder, null);
      } else if (st && st.kind === 'quick_convert') {
        await doConvertLegacy(st.tier, st.input);
      }
    } catch (e) {
      setStatus(`初始化异常：${parseErr(e).message}`, 'error');
      renderAll();
    }
  }

  boot();
})();
