/* Mizar — Windows 11 Fluent 2 Interactive Frontend (Zero-Bundler ES) */
(() => {
  'use strict';

  const tauri = window.__TAURI__;
  const invoke = tauri.core.invoke;
  const listen = tauri.event.listen;
  const i18n = window.MizarI18n;
  const t = (key, params) => i18n.t(key, params);

  const RECENT_KEY = 'mizar_recent_archives_v1';
  const THEME_KEY = 'mizar_theme_v1';

  const state = {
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
    if (!e) return { code: 'ERROR', message: t('common.unknownError') };
    if (typeof e === 'string') return { code: 'ERROR', message: e };
    if (typeof e === 'object' && 'message' in e) {
      return { code: e.code || 'ERROR', message: String(e.message) };
    }
    return { code: 'ERROR', message: String(e) };
  }

  function formatTier(obj) {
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

  function formatEncryption(obj) {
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

  function formatFileKind(kind) {
    const k = kind || 'binary';
    return t(`fileKind.${k}`);
  }

  function syncWindowTitle() {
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

  function setStatus(text, kind = 'normal', isReady = false) {
    state.statusText = text;
    state.statusKind = kind;
    state.statusIsReady = !!isReady;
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
    shieldAlert: (s = 22) => `<svg width="${s}" height="${s}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 2.8v5.5c0 4.2-2.9 7.2-7 8.9-4.1-1.7-7-4.7-7-8.9V5.8L12 3z"/><path d="M12 8.2v4.6"/><circle cx="12" cy="15.8" r="0.7" fill="currentColor" stroke="none"/></svg>`,
    alertTriangle: (s = 22) => `<svg width="${s}" height="${s}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.3 3.9L2.4 17.6A1.9 1.9 0 004.1 20.5h15.8a1.9 1.9 0 001.7-2.9L13.7 3.9a1.9 1.9 0 00-3.4 0z"/><path d="M12 9v4.5"/><circle cx="12" cy="16.8" r="0.75" fill="currentColor" stroke="none"/></svg>`,
    info: (s = 15) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="10" cy="10" r="6.8"/><path d="M10 9.2v4.2M10 6.6h.01"/></svg>`,
    convert: (s = 15) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7.5h11.5m0 0L12.5 4.5m3 3l-3 3"/><path d="M16 12.5H4.5m0 0l3 3m-3-3l3-3"/></svg>`,
    search: (s = 14) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="9" cy="9" r="5.5"/><path d="M13.2 13.2L16.8 16.8"/></svg>`,
    up: (s = 15) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M10 15.5V4.8m0 0L5.8 9m4.2-4.2L14.2 9"/></svg>`,
    sidebar: (s = 15) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="14" height="12" rx="2"/><path d="M7.5 4v12"/></svg>`,
    inspector: (s = 15) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="14" height="12" rx="2"/><path d="M12.5 4v12"/></svg>`,
    archive: (s = 16) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="14" height="3.6" rx="1"/><path d="M4.5 7.6v7.9A1.5 1.5 0 006 17h8a1.5 1.5 0 001.5-1.5V7.6"/><path d="M8.4 11.2h3.2"/></svg>`,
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
    book: (s = 15) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M3.5 4.5h4.8A2.2 2.2 0 0110 6.5v9.8a1.7 1.7 0 00-1.7-1.4H3.5V4.5z"/><path d="M16.5 4.5h-4.8A2.2 2.2 0 0010 6.5v9.8a1.7 1.7 0 011.7-1.4h4.8V4.5z"/></svg>`,
    help: (s = 15) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="10" cy="10" r="6.8"/><path d="M8.1 7.9a2 2 0 013.8.7c0 1.3-1.9 1.6-1.9 2.8"/><circle cx="10" cy="13.9" r="0.65" fill="currentColor" stroke="none"/></svg>`,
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

  function rowKey(r) {
    return r.kind === 'folder' ? r.fullPath : r.entry.path;
  }

  function sortVisibleRows(dirs, directFiles) {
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

  function computeVisibleRows() {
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

  function activateRow(r) {
    if (!r) return;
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
  }

  async function doDragOutRows(dragPaths) {
    if (!state.archive || state.busy || state.draggingOut || !dragPaths || dragPaths.length === 0) return;
    state.draggingOut = true;
    setStatus(t('status.dragPreparing', { count: dragPaths.length }), 'normal');
    try {
      const dropped = await invoke('start_drag_out', {
        paths: dragPaths,
        baseDir: state.curDir || null,
      });
      if (dropped) {
        setStatus(t('status.dragDone', { count: dragPaths.length }), 'success');
      } else {
        setStatus(t('status.ready'), 'normal', true);
      }
    } catch (e) {
      const err = parseErr(e);
      if (err.code === 'PASSWORD_REQUIRED' || err.code === 'WRONG_PASSWORD') {
        openPasswordModal({
          mode: state.archive.is_remote ? 'open_remote' : 'open',
          targetPath: state.archive.path,
          errorMsg: t('pw.errExtract'),
        });
      } else if (isSecurityAlertError(err)) {
        openSecurityAlertModal(err, { targetPath: state.archive ? state.archive.path : '' });
      }
      setStatus(t('status.dragFailed', { msg: err.message }), 'error');
    } finally {
      state.draggingOut = false;
    }
  }

  function applyCompactMode(enabled, width, height) {
    state.compactMode = !!enabled;
    document.body.classList.toggle('compact-mode', state.compactMode);
    if (state.compactMode) {
      invoke('set_window_mode', { mode: 'compact', width: width || 460, height: height || 215 }).catch(() => {});
    } else {
      invoke('set_window_mode', { mode: 'full' }).catch(() => {});
    }
  }

  function currentSiblingImages() {
    return computeVisibleRows()
      .filter((r) => r.kind === 'file' && r.entry.file_kind === 'image')
      .map((r) => r.entry.path);
  }

  function isSecurityAlertError(err) {
    if (!err || !err.code) return false;
    return (
      err.code === 'ZIP_BOMB' ||
      err.code === 'INVALID_ARCHIVE' ||
      err.code === 'SECURITY_BLOCK' ||
      err.code === 'INTEGRITY_FAILED'
    );
  }

  function openSecurityAlertModal(err, opts = {}) {
    const code = (err && err.code) || 'ERROR';
    const detail = (err && err.message) || t('common.unknownError');
    let severity = 'warning';
    let badge = t('alert.badgeInvalid');
    let title = t('alert.opFailTitle');
    let sub = t('alert.opFailSub');
    let hint = null;

    if (code === 'ZIP_BOMB') {
      severity = 'danger';
      badge = t('alert.badgeBlocked');
      title = t('alert.bombTitle');
      sub = t('alert.bombSub');
      hint = t('alert.bombHint');
    } else if (code === 'SECURITY_BLOCK') {
      severity = 'danger';
      badge = t('alert.badgeBlocked');
      title = t('alert.securityTitle');
      sub = t('alert.securitySub');
      hint = t('alert.securityHint');
    } else if (code === 'INTEGRITY_FAILED') {
      severity = 'danger';
      badge = t('alert.badgeBlocked');
      title = t('alert.integrityTitle');
      sub = t('alert.integritySub');
      hint = t('alert.integrityHint');
    } else if (code === 'INVALID_ARCHIVE') {
      severity = 'warning';
      badge = t('alert.badgeInvalid');
      title = t('alert.invalidTitle');
      sub = t('alert.invalidSub');
      hint = t('alert.invalidHint');
    }

    state.modal = {
      type: 'security_alert',
      code,
      severity,
      badge,
      title,
      sub,
      hint,
      detail,
      targetPath: opts.targetPath || '',
      autoCloseOnDismiss: !!opts.autoCloseOnDismiss,
    };
    if (state.compactMode) {
      applyCompactMode(true, 540, 395);
    }
    renderModal();
    setTimeout(() => {
      document.getElementById('sa-ok')?.focus();
    }, 20);
  }

  async function closeAppAfterQuickAction() {
    if (state.progress) {
      state.progress.fraction = 1;
      renderModal();
    }
    await new Promise((r) => setTimeout(r, 220));
    try {
      await invoke('close_app_window');
    } catch {}
  }

  /* ---------------- Core Backend Actions ---------------- */

  async function doOpenArchive(path, password = null) {
    if (!path) return;
    state.busy = true;
    setStatus(t('status.opening', { path }), 'normal');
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
      syncWindowTitle();
      const snapTag = arc.total_snapshots > 1 ? t('status.tagSnapshots', { count: arc.total_snapshots }) : '';
      const volTag = arc.volume_count > 1 ? t('status.tagVolumes', { count: arc.volume_count }) : '';
      const keyTag = arc.is_multi_scope && arc.access_label ? t('status.tagKey', { label: arc.access_label }) : '';
      setStatus(
        arc.kind === 'legacy'
          ? t('status.openedLegacy', { tier: formatTier(arc), name: arc.name, count: arc.files.length })
          : t('status.openedMizar', { name: arc.name, count: arc.files.length, tier: formatTier(arc), volTag, snapTag, keyTag }),
        'normal'
      );
    } catch (e) {
      const err = parseErr(e);
      if (err.code === 'PASSWORD_REQUIRED' || err.code === 'WRONG_PASSWORD') {
        openPasswordModal({
          mode: 'open',
          targetPath: path,
          errorMsg: err.message,
        });
      } else if (isSecurityAlertError(err)) {
        openSecurityAlertModal(err, { targetPath: path });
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
    setStatus(t('status.connectingRemote', { url }), 'normal');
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
      syncWindowTitle();
      const st = arc.remote_stats;
      const netTag = st
        ? t('status.remoteNetTag', { downloaded: formatBytes(st.bytes_downloaded), total: formatBytes(st.total_size), pct: calcSavedPct(st) })
        : '';
      const keyTag = arc.is_multi_scope && arc.access_label ? t('status.tagKey', { label: arc.access_label }) : '';
      setStatus(t('status.connectedRemote', { name: arc.name, count: arc.files.length, keyTag, netTag }), 'success');
    } catch (e) {
      const err = parseErr(e);
      if (err.code === 'PASSWORD_REQUIRED' || err.code === 'WRONG_PASSWORD') {
        openPasswordModal({
          mode: 'open_remote',
          targetPath: url,
          errorMsg: err.message,
        });
      } else if (isSecurityAlertError(err)) {
        openSecurityAlertModal(err, { targetPath: url });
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
    showProgressModal(
      selectedPaths.length > 0
        ? t('prog.extractSelected', { count: selectedPaths.length })
        : t('prog.extractAll')
    );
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
        t('status.extractDone', {
          count: res.files_extracted,
          size: formatBytes(res.bytes_extracted),
          dest: res.dest_dir,
          ms: res.elapsed_ms,
        }),
        'success'
      );
    } catch (e) {
      const err = parseErr(e);
      if (err.code === 'CANCELLED') {
        setStatus(t('status.extractCancelled'), 'normal');
      } else if (err.code === 'PASSWORD_REQUIRED' || err.code === 'WRONG_PASSWORD') {
        openPasswordModal({
          mode: state.archive.is_remote ? 'open_remote' : 'open',
          targetPath: state.archive.path,
          errorMsg: t('pw.errExtract'),
        });
        setStatus(err.message, 'error');
      } else {
        setStatus(t('status.extractFailed', { msg: err.message }), 'error');
        if (isSecurityAlertError(err)) {
          openSecurityAlertModal(err, { targetPath: state.archive ? state.archive.path : '' });
        }
      }
    } finally {
      state.busy = false;
      hideProgressModal();
      renderAll();
    }
  }

  async function doQuickExtract(
    archivePath,
    toSubfolder,
    password = null,
    autoClose = false,
    destDir = null,
    overwrite = false
  ) {
    state.busy = true;
    state.modal = null;
    showProgressModal(toSubfolder ? t('prog.quickExtractSub') : t('prog.quickExtractHere'));
    let shouldAutoClose = false;
    try {
      const res = await invoke('extract_archive', {
        req: {
          dest_dir: destDir || null,
          selected_paths: [],
          quick_archive: archivePath,
          quick_to_subfolder: toSubfolder,
          password,
          overwrite: !!overwrite,
        },
      });
      if (state.modal && state.modal.type === 'password') state.modal = null;
      setStatus(
        t('status.quickExtractDone', {
          count: res.files_extracted,
          size: formatBytes(res.bytes_extracted),
          dest: res.dest_dir,
          ms: res.elapsed_ms,
        }),
        'success'
      );
      if (autoClose) {
        shouldAutoClose = true;
        await closeAppAfterQuickAction();
      }
    } catch (e) {
      const err = parseErr(e);
      if (err.code === 'PASSWORD_REQUIRED' || err.code === 'WRONG_PASSWORD') {
        openPasswordModal({
          mode: 'quick_extract',
          targetPath: archivePath,
          toSubfolder,
          destDir: destDir || null,
          overwrite: !!overwrite,
          autoClose,
          errorMsg: err.message,
        });
      } else {
        openSecurityAlertModal(err, {
          targetPath: archivePath,
          autoCloseOnDismiss: autoClose && !state.archive,
        });
      }
      setStatus(err.message, 'error');
    } finally {
      state.busy = false;
      if (!shouldAutoClose) {
        hideProgressModal();
        renderAll();
      }
    }
  }

  async function doQuickPack(tier, targetPath, autoClose = false) {
    state.busy = true;
    showProgressModal(t('prog.quickPack', { tier }));
    let shouldAutoClose = false;
    try {
      const stats = await invoke('quick_pack', { tier, target: targetPath });
      const ratio = stats.raw_bytes > 0 ? ((stats.archive_bytes / stats.raw_bytes) * 100).toFixed(1) : '100.0';
      setStatus(
        t('status.quickPackDone', {
          path: stats.output_path,
          raw: formatBytes(stats.raw_bytes),
          arc: formatBytes(stats.archive_bytes),
          ratio,
          ms: stats.elapsed_ms,
        }),
        'success'
      );
      if (autoClose) {
        shouldAutoClose = true;
        await closeAppAfterQuickAction();
      } else {
        await doOpenArchive(stats.output_path, null);
      }
    } catch (e) {
      const err = parseErr(e);
      setStatus(t('status.quickPackFailed', { msg: err.message }), 'error');
      if (autoClose || isSecurityAlertError(err)) {
        openSecurityAlertModal(err, {
          targetPath,
          autoCloseOnDismiss: autoClose && !state.archive,
        });
      }
    } finally {
      state.busy = false;
      if (!shouldAutoClose) {
        hideProgressModal();
        renderAll();
      }
    }
  }

  async function doQuickPackLegacy(format, targetPath, autoClose = false) {
    state.busy = true;
    showProgressModal(t('prog.quickPackLegacy', { format: format.toUpperCase() }));
    let shouldAutoClose = false;
    try {
      const stats = await invoke('quick_pack_legacy', { format, target: targetPath });
      const ratio = stats.raw_bytes > 0 ? ((stats.archive_bytes / stats.raw_bytes) * 100).toFixed(1) : '100.0';
      const msg = t('status.legacyPackDone', {
        path: stats.output_path,
        raw: formatBytes(stats.raw_bytes),
        arc: formatBytes(stats.archive_bytes),
        ratio,
        ms: stats.elapsed_ms,
      });
      if (autoClose) {
        shouldAutoClose = true;
        setStatus(msg, 'success');
        await closeAppAfterQuickAction();
      } else {
        await doOpenArchive(stats.output_path, null);
        setStatus(msg, 'success');
      }
    } catch (e) {
      const err = parseErr(e);
      setStatus(t('status.legacyPackFailed', { msg: err.message }), 'error');
      if (autoClose || isSecurityAlertError(err)) {
        openSecurityAlertModal(err, {
          targetPath,
          autoCloseOnDismiss: autoClose && !state.archive,
        });
      }
    } finally {
      state.busy = false;
      if (!shouldAutoClose) {
        hideProgressModal();
        renderAll();
      }
    }
  }

  async function doConvertLegacy(tier, inputPath = null, autoClose = false, password = null) {
    if (state.busy) return;
    state.modal = null;
    state.busy = true;
    showProgressModal(t('prog.convert', { tier }));
    let shouldAutoClose = false;
    try {
      const stats = await invoke('convert_legacy', { tier, inputPath, password: password || null });
      const ratio = stats.raw_bytes > 0 ? ((stats.archive_bytes / stats.raw_bytes) * 100).toFixed(1) : '100.0';
      const msg = t('status.convertDone', {
        path: stats.output_path,
        raw: formatBytes(stats.raw_bytes),
        arc: formatBytes(stats.archive_bytes),
        ratio,
        ms: stats.elapsed_ms,
      });
      if (autoClose) {
        shouldAutoClose = true;
        setStatus(msg, 'success');
        await closeAppAfterQuickAction();
      } else {
        await doOpenArchive(stats.output_path, password || null);
        setStatus(msg, 'success');
      }
    } catch (e) {
      const err = parseErr(e);
      if (err.code === 'PASSWORD_REQUIRED' || err.code === 'WRONG_PASSWORD') {
        openPasswordModal({
          mode: 'quick_convert',
          targetPath: inputPath || (state.archive ? state.archive.path : ''),
          targetFormat: tier,
          autoClose,
          errorMsg: err.code === 'WRONG_PASSWORD' ? err.message : t('pw.errConvert'),
        });
      } else {
        setStatus(t('status.convertFailed', { msg: err.message }), 'error');
        if (autoClose || isSecurityAlertError(err)) {
          openSecurityAlertModal(err, {
            targetPath: inputPath || (state.archive ? state.archive.path : ''),
            autoCloseOnDismiss: autoClose && !state.archive,
          });
        }
      }
    } finally {
      state.busy = false;
      if (!shouldAutoClose) {
        hideProgressModal();
        renderAll();
      }
    }
  }

  async function doConvertArchiveTo(inputPath, outputPath, targetFormat, password = null, overwrite = false, autoClose = false, preservePassword = true) {
    if (state.busy) return;
    state.modal = null;
    state.busy = true;
    showProgressModal(t('prog.convertTo', { ext: packFormatExt(targetFormat) }));
    let shouldAutoClose = false;
    try {
      const stats = await invoke('convert_archive_to', {
        req: {
          input_path: inputPath,
          output_path: outputPath,
          target_format: targetFormat,
          password: password || null,
          overwrite: !!overwrite,
          preserve_password: !!preservePassword,
        },
      });
      const ratio = stats.raw_bytes > 0 ? ((stats.archive_bytes / stats.raw_bytes) * 100).toFixed(1) : '100.0';
      const msg = t('status.convertDone', {
        path: stats.output_path,
        raw: formatBytes(stats.raw_bytes),
        arc: formatBytes(stats.archive_bytes),
        ratio,
        ms: stats.elapsed_ms,
      });
      if (autoClose) {
        shouldAutoClose = true;
        setStatus(msg, 'success');
        await closeAppAfterQuickAction();
      } else {
        setStatus(msg, 'success');
      }
    } catch (e) {
      const err = parseErr(e);
      if (err.code === 'PASSWORD_REQUIRED' || err.code === 'WRONG_PASSWORD') {
        openPasswordModal({
          mode: 'convert_to',
          targetPath: inputPath,
          outputPath,
          targetFormat,
          overwrite: !!overwrite,
          preservePassword: !!preservePassword,
          autoClose,
          errorMsg: err.code === 'WRONG_PASSWORD' ? err.message : t('pw.errConvert'),
        });
      } else {
        setStatus(t('status.convertFailed', { msg: err.message }), 'error');
        if (autoClose || isSecurityAlertError(err)) {
          openSecurityAlertModal(err, {
            targetPath: inputPath,
            autoCloseOnDismiss: autoClose && !state.archive,
          });
        }
      }
    } finally {
      state.busy = false;
      if (!shouldAutoClose) {
        hideProgressModal();
        renderAll();
      }
    }
  }

  async function doExtractSingle(archivePath) {
    if (state.busy) return;
    state.busy = true;
    setStatus(t('status.extractingSingle', { path: archivePath }), 'normal');
    try {
      const saved = await invoke('extract_single_file', { archivePath });
      await refreshRemoteStats();
      setStatus(t('status.extractSingleDone', { dest: saved }), 'success');
    } catch (e) {
      const err = parseErr(e);
      if (err.code === 'CANCELLED') {
        setStatus(t('status.extractSingleCancelled'), 'normal');
      } else if (err.code === 'PASSWORD_REQUIRED') {
        openPasswordModal({ mode: state.archive.is_remote ? 'open_remote' : 'open', targetPath: state.archive.path, errorMsg: err.message });
      } else {
        setStatus(t('status.extractSingleFailed', { msg: err.message }), 'error');
        if (isSecurityAlertError(err)) {
          openSecurityAlertModal(err, { targetPath: archivePath });
        }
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
    showProgressModal(t('prog.append'));
    try {
      const st = await invoke('append_files', { inputs });
      const msg = t('status.appendDone', {
        ver: st.new_version,
        added: st.files_added,
        modified: st.files_modified,
        unchanged: st.files_unchanged,
        bytes: formatBytes(st.bytes_appended),
        ms: st.elapsed_ms,
      });
      await reloadCurrentArchive();
      setStatus(msg, 'success');
    } catch (e) {
      const err = parseErr(e);
      if (err.code === 'PASSWORD_REQUIRED') {
        openPasswordModal({ mode: 'open', targetPath: state.archive.path, errorMsg: t('pw.errAppend') });
      }
      setStatus(t('status.appendFailed', { msg: err.message }), 'error');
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
    showProgressModal(t('prog.remove'));
    try {
      const st = await invoke('remove_selected', { targets });
      state.selected.clear();
      const msg = t('status.removeDone', {
        ver: st.new_version,
        removed: st.files_removed,
        remaining: st.files_remaining,
        ms: st.elapsed_ms,
      });
      await reloadCurrentArchive();
      setStatus(msg, 'success');
    } catch (e) {
      const err = parseErr(e);
      if (err.code === 'PASSWORD_REQUIRED') {
        openPasswordModal({ mode: 'open', targetPath: state.archive.path, errorMsg: t('pw.errRemove') });
      }
      setStatus(t('status.removeFailed', { msg: err.message }), 'error');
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
    syncWindowTitle();
  }

  async function doVerify() {
    if (!state.archive || state.archive.kind !== 'mizar' || state.busy) return;
    state.busy = true;
    setStatus(t('status.verifying'), 'normal');
    renderCommandBar();
    try {
      const r = await invoke('verify_archive');
      await refreshRemoteStats();
      setStatus(
        t('status.verifyOk', {
          chunks: r.chunks_checked,
          files: r.files_checked,
          tier: formatTier(r),
          enc: formatEncryption(r),
          ms: r.elapsed_ms,
        }),
        'success'
      );
    } catch (e) {
      const err = parseErr(e);
      if (err.code === 'PASSWORD_REQUIRED') {
        openPasswordModal({ mode: state.archive.is_remote ? 'open_remote' : 'open', targetPath: state.archive.path, errorMsg: t('pw.errVerify') });
      } else if (isSecurityAlertError(err)) {
        openSecurityAlertModal(err, { targetPath: state.archive ? state.archive.path : '' });
      }
      setStatus(t('status.verifyFail', { msg: err.message }), 'error');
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
    setStatus(t('status.searching', { query: q }), 'normal');
    try {
      const rep = await invoke('search_archive', {
        query: q,
        regex: state.searchRegex,
        caseInsensitive: state.searchIcase,
      });
      state.searchReport = rep;
      await refreshRemoteStats();
      const ms = (rep.elapsed_us / 1000).toFixed(2);
      const mode = rep.used_index ? t('search.modeIndex') : t('search.modeScan');
      setStatus(
        t('status.searchDone', {
          query: q,
          hits: rep.hits.length,
          scanned: rep.candidate_chunks,
          total: rep.total_chunks,
          mode,
          ms,
        }),
        'success'
      );
    } catch (e) {
      const err = parseErr(e);
      if (err.code === 'PASSWORD_REQUIRED') {
        openPasswordModal({ mode: state.archive.is_remote ? 'open_remote' : 'open', targetPath: state.archive.path, errorMsg: t('pw.errSearch') });
      }
      setStatus(t('status.searchFailed', { msg: err.message }), 'error');
    } finally {
      state.busy = false;
      renderAll();
    }
  }

  async function doOpenNative(archivePath) {
    if (state.busy) return;
    state.busy = true;
    setStatus(t('status.openingNative', { path: archivePath }), 'normal');
    try {
      await invoke('open_native', { archivePath });
      await refreshRemoteStats();
      setStatus(t('status.openedNative', { path: archivePath }), 'success');
    } catch (e) {
      const err = parseErr(e);
      if (err.code === 'PASSWORD_REQUIRED') {
        openPasswordModal({ mode: state.archive.is_remote ? 'open_remote' : 'open', targetPath: state.archive.path, errorMsg: t('pw.errOpen') });
      } else if (isSecurityAlertError(err)) {
        openSecurityAlertModal(err, { targetPath: archivePath });
      }
      setStatus(t('status.openNativeFailed', { msg: err.message }), 'error');
    } finally {
      state.busy = false;
      renderAll();
    }
  }

  async function doPreviewText(archivePath, highlightLine = null) {
    if (state.busy) return;
    state.busy = true;
    setStatus(t('status.readingText', { path: archivePath }), 'normal');
    try {
      const data = await invoke('preview_text', { archivePath, highlightLine });
      await refreshRemoteStats();
      state.modal = { type: 'text_preview', data };
      setStatus(t('status.previewTextOk', { path: archivePath }), 'success');
    } catch (e) {
      const err = parseErr(e);
      if (err.code === 'PASSWORD_REQUIRED') {
        openPasswordModal({ mode: state.archive.is_remote ? 'open_remote' : 'open', targetPath: state.archive.path, errorMsg: t('pw.errPreview') });
      } else if (isSecurityAlertError(err)) {
        openSecurityAlertModal(err, { targetPath: archivePath });
      }
      setStatus(t('status.previewTextFailed', { msg: err.message }), 'error');
    } finally {
      state.busy = false;
      renderAll();
    }
  }

  async function doPreviewImage(archivePath, siblings = null) {
    if (state.busy) return;
    const sibs = siblings || currentSiblingImages();
    state.busy = true;
    setStatus(t('status.decodingImg', { path: archivePath }), 'normal');
    try {
      const data = await invoke('preview_image', { archivePath });
      await refreshRemoteStats();
      state.modal = { type: 'image_preview', data, siblings: sibs, zoom: 0 };
      setStatus(
        t('status.previewImgOk', {
          path: archivePath,
          w: data.width,
          h: data.height,
          size: formatBytes(data.file_bytes),
        }),
        'success'
      );
    } catch (e) {
      const err = parseErr(e);
      if (err.code === 'PASSWORD_REQUIRED') {
        openPasswordModal({ mode: state.archive.is_remote ? 'open_remote' : 'open', targetPath: state.archive.path, errorMsg: t('pw.errImg') });
      } else if (isSecurityAlertError(err)) {
        openSecurityAlertModal(err, { targetPath: archivePath });
      }
      setStatus(t('status.previewImgFailed', { msg: err.message }), 'error');
    } finally {
      state.busy = false;
      renderAll();
    }
  }

  async function doToggleShell() {
    if (state.shellBusy) return;
    state.shellBusy = true;
    try {
      const res = await invoke('toggle_preview_pane');
      state.previewPaneEnabled = !!res.enabled;
      setStatus(state.previewPaneEnabled ? t('status.shellToggleOn') : t('status.shellToggleOff'), state.previewPaneEnabled ? 'success' : 'normal');
      renderCommandBar();
      refreshInspector();
    } catch (e) {
      setStatus(t('status.shellToggleFailed', { msg: parseErr(e).message }), 'error');
    } finally {
      state.shellBusy = false;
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
      setStatus(t('status.historyLoadFailed', { msg: parseErr(e).message }), 'error');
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

  async function openPackModal(initialInputs = [], opts = {}) {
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
      autoCloseOnSuccess: !!opts.autoCloseOnSuccess,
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
    setStatus(t('status.mounting'), 'normal');
    renderCommandBar();
    try {
      const info = await invoke('mount_current_archive', { driveLetter });
      state.mountedDrive = info;
      if (state.modal && state.modal.type === 'mount_pick') state.modal = null;
      setStatus(
        t('status.mounted', { root: info.drive_root, count: info.file_count }),
        'success'
      );
    } catch (e) {
      const err = parseErr(e);
      if (state.modal && state.modal.type === 'mount_pick') {
        state.modal.errorMsg = err.message;
      }
      setStatus(t('status.mountFailed', { msg: err.message }), 'error');
    } finally {
      state.busy = false;
      renderAll();
    }
  }

  async function doUnmountDrive() {
    if (!state.mountedDrive || state.busy) return;
    const prevRoot = state.mountedDrive.drive_root;
    state.busy = true;
    setStatus(t('status.unmounting', { root: prevRoot }), 'normal');
    renderCommandBar();
    try {
      await invoke('unmount_current_archive');
      state.mountedDrive = null;
      setStatus(t('status.unmounted', { root: prevRoot }), 'success');
    } catch (e) {
      setStatus(t('status.unmountFailed', { msg: parseErr(e).message }), 'error');
    } finally {
      state.busy = false;
      renderAll();
    }
  }

  async function doOpenMountedDrive() {
    if (!state.mountedDrive) return;
    try {
      await invoke('open_drive_in_explorer');
    } catch (e) {
      setStatus(t('status.openDriveFailed', { msg: parseErr(e).message }), 'error');
    }
  }

  async function doMergeVolumes(explicitPartPath = null) {
    if (state.busy) return;
    state.busy = true;
    showProgressModal(t('prog.merge'));
    try {
      const res = await invoke('merge_volume_archive', { partPath: explicitPartPath });
      const msg = t('status.mergeDone', {
        parts: res.parts_merged,
        path: res.output_path,
        size: formatBytes(res.total_bytes),
        ms: res.elapsed_ms,
      });
      await doOpenArchive(res.output_path, null);
      setStatus(msg, 'success');
    } catch (e) {
      const err = parseErr(e);
      if (err.code === 'CANCELLED') {
        setStatus(t('status.mergeCancelled'), 'normal');
      } else {
        setStatus(t('status.mergeFailed', { msg: err.message }), 'error');
        if (isSecurityAlertError(err)) {
          openSecurityAlertModal(err, { targetPath: explicitPartPath || (state.archive ? state.archive.path : '') });
        }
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
      errorMsg: drives.length === 0 ? t('mount.noFreeDrives') : null,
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
      title: opts.title || t('pw.titleDefault'),
      hint: opts.hint || null,
      targetPath: opts.targetPath || '',
      toSubfolder: !!opts.toSubfolder,
      destDir: opts.destDir || null,
      outputPath: opts.outputPath || null,
      targetFormat: opts.targetFormat || null,
      overwrite: !!opts.overwrite,
      preservePassword: opts.preservePassword !== false,
      autoClose: !!opts.autoClose,
      password: '',
      showPassword: false,
      errorMsg: opts.errorMsg || null,
    };
    if (state.compactMode) {
      applyCompactMode(true, 460, 275);
    }
    renderModal();
    setTimeout(() => {
      const el = document.getElementById('pw-input');
      if (el) el.focus();
    }, 20);
  }

  function openExtractToModal(archive, defaultDir, folderName) {
    state.modal = {
      type: 'extract_to',
      archive: archive || '',
      destDir: defaultDir || '',
      folderName: folderName || 'extracted',
      toSubfolder: true,
      overwrite: false,
      errorMsg: null,
    };
    if (state.compactMode) {
      applyCompactMode(true, 510, 420);
    }
    renderModal();
    setTimeout(() => {
      document.getElementById('et-dest')?.focus();
    }, 20);
  }

  function openPackToModal(paths, defaultDir, defaultName) {
    state.modal = {
      type: 'pack_to',
      paths: Array.isArray(paths) ? paths : [],
      destDir: defaultDir || '',
      fileName: defaultName || 'archive',
      format: 'balanced', // 'balanced' | 'fast' | 'extreme' | 'zip' | '7z' | 'targz'
      errorMsg: null,
    };
    if (state.compactMode) {
      applyCompactMode(true, 530, 480);
    }
    renderModal();
    setTimeout(() => {
      const el = document.getElementById('pt-name');
      if (el) {
        el.focus();
        el.select();
      }
    }, 20);
  }

  function stripArchiveStemJs(name) {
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

  function openConvertCurrentArchive() {
    const arc = state.archive;
    if (!arc || arc.is_remote) return;
    const p = String(arc.path || '');
    const sepIdx = Math.max(p.lastIndexOf('\\'), p.lastIndexOf('/'));
    const defaultDir = sepIdx > 0 ? p.slice(0, sepIdx) : '';
    const fileName = sepIdx >= 0 ? p.slice(sepIdx + 1) : p;
    const defaultName = stripArchiveStemJs(fileName);
    const srcFmt = arc.tier_code === 'tar.gz' ? 'targz' : (arc.tier_code || '');
    openConvertToModal(p, defaultDir, defaultName, srcFmt, !!arc.is_encrypted, false);
  }

  function openConvertToModal(archive, defaultDir, defaultName, sourceFormat, sourceEncrypted = false, autoClose = true) {
    const srcFmt = (sourceFormat || '').toLowerCase();
    const isMizarSrc = srcFmt === 'fast' || srcFmt === 'balanced' || srcFmt === 'extreme';
    const defaultTarget = isMizarSrc ? 'zip' : 'balanced';
    state.modal = {
      type: 'convert_to',
      archive: archive || '',
      destDir: defaultDir || '',
      fileName: defaultName || 'archive',
      sourceFormat: srcFmt,
      sourceEncrypted: !!sourceEncrypted,
      preservePassword: true,
      autoClose: !!autoClose,
      format: defaultTarget,
      overwrite: false,
      errorMsg: null,
    };
    if (state.compactMode) {
      applyCompactMode(true, 530, sourceEncrypted ? 548 : 515);
    }
    renderModal();
    setTimeout(() => {
      const el = document.getElementById('ct-name');
      if (el) {
        el.focus();
        el.select();
      }
    }, 20);
  }

  function showProgressModal(title) {
    state.progress = {
      title,
      phase: t('prog.preparing'),
      fraction: 0,
      done_bytes: 0,
      total_bytes: 0,
      detail: t('prog.initEngine'),
      elapsed_ms: 0,
    };
    if (state.compactMode) {
      applyCompactMode(true, 460, 215);
    }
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

    const wasSearchFocused = document.activeElement && document.activeElement.id === 'search-input';
    const prevSelStart = wasSearchFocused ? document.activeElement.selectionStart : null;
    const prevSelEnd = wasSearchFocused ? document.activeElement.selectionEnd : null;

    el.classList.toggle('welcome-bar', !hasArc);

    if (!hasArc) {
      el.innerHTML = `
        <div class="tb-left"></div>
        <div class="tb-right">
          ${state.supportsShellIntegration ? `
            <button class="btn-ghost" id="cmd-shell" title="${esc(t('cmd.shellTip'))}">
              <span class="shell-dot ${state.previewPaneEnabled ? 'on' : ''}"></span>
              <span>${esc(t('cmd.shell', { state: state.previewPaneEnabled ? t('common.on') : t('common.off') }))}</span>
            </button>
            <span class="tb-sep"></span>
          ` : ''}
          <button class="btn-ghost" id="cmd-lang" title="${esc(t('cmd.langTip'))}">
            <span>${esc(i18n.shortLabel())}</span>
            ${IC.chevDown(11)}
          </button>
          <button class="btn-ghost btn-icon" id="cmd-docs" title="${esc(t('cmd.docsTip'))}">
            <span class="ic">${IC.book(15)}</span>
          </button>
          <button class="btn-ghost btn-icon" id="cmd-theme" title="${esc(t('cmd.themeTip'))}">
            <span class="ic">${state.theme === 'dark' ? IC.sun(15) : IC.moon(15)}</span>
          </button>
        </div>
      `;
    } else {
      const crumbs = state.curDir ? state.curDir.split('/') : [];
      const crumbHtml = [
        `<button class="crumb-btn ${crumbs.length === 0 ? 'current' : ''}" data-dir="" title="${esc(state.archive.path)}">${esc(t('sidebar.allFiles'))}</button>`,
        ...crumbs.map((c, idx) => {
          const target = crumbs.slice(0, idx + 1).join('/');
          const cur = idx === crumbs.length - 1;
          return `<span class="crumb-sep">›</span><button class="crumb-btn ${cur ? 'current' : ''}" data-dir="${esc(target)}">${esc(c)}</button>`;
        }),
      ].join('');

      const placeholder = state.searchContent && isMizar
        ? t('nav.searchContentPlaceholder')
        : t('nav.searchNamePlaceholder');

      const extractLabel = selCount === 0
        ? t('cmd.extractAll')
        : t('cmd.extractSelected', { count: selCount });

      const isMulti = isMizar && !!state.archive.is_multi_scope;
      const isRemote = isMizar && !!state.archive.is_remote;
      const isSplit = isMizar && (state.archive.volume_count || 1) > 1;
      const canMutate = viewingLatest && !isMulti && !isRemote && !isSplit;
      const mutTip = isRemote
        ? t('cmd.mutDisabledRemote')
        : isSplit
          ? t('cmd.mutDisabledSplit')
          : isMulti
            ? t('cmd.mutDisabledMulti')
            : '';

      el.innerHTML = `
        <div class="tb-left">
          <button class="btn-ghost btn-icon ${state.sidebarOpen ? 'active-pill' : ''}" id="cmd-sidebar" title="${esc(t('cmd.sidebarTip'))}">
            <span class="ic">${IC.sidebar(15)}</span>
          </button>
          <button class="btn-ghost btn-icon" id="nav-up" ${!state.curDir ? 'disabled' : ''} title="${esc(t('nav.upTip'))}">
            <span class="ic">${IC.up(14)}</span>
          </button>
          <div class="tb-crumbs" id="nav-crumbs">${crumbHtml}</div>
        </div>

        <div class="tb-search">
          <span class="tb-search-ic">${IC.search(13)}</span>
          <input type="text" id="search-input" value="${esc(state.searchQuery)}" placeholder="${esc(placeholder)}" autocomplete="off" />
          <button class="search-clear-btn ${state.searchQuery ? '' : 'hidden'}" id="search-clear" title="${esc(t('nav.clearSearchTip'))}">✕</button>
          ${isMizar ? `
            <div class="search-toggles">
              <button class="s-pill ${state.searchContent ? 'on' : ''}" id="tog-content" title="${esc(t('nav.searchContentTip'))}">${esc(t('nav.searchContentBtn'))}</button>
              <button class="s-pill mono ${state.searchRegex ? 'on' : ''}" id="tog-regex" title="${esc(t('nav.regexTip'))}">.*</button>
              <button class="s-pill ${!state.searchIcase ? 'on' : ''}" id="tog-case" title="${esc(t('nav.caseTip'))}">Aa</button>
            </div>
          ` : ''}
        </div>

        <div class="tb-right">
          ${isMizar ? `
            <button class="btn-std" id="cmd-append" ${busy || !canMutate ? 'disabled' : ''} title="${esc(mutTip || t('cmd.appendTip'))}">
              <span class="ic">${IC.append(14)}</span><span>${esc(t('cmd.append'))}</span>
            </button>
          ` : ''}
          <button class="btn-std" id="cmd-convert" ${busy || isRemote ? 'disabled' : ''} title="${esc(isRemote ? t('cmd.convertDisabledRemote') : t('cmd.convertTip'))}">
            <span class="ic">${IC.convert(14)}</span><span>${esc(t('cmd.convert'))}</span>
          </button>
          <button class="btn-primary" id="cmd-extract" ${busy ? 'disabled' : ''}>
            ${IC.extract(14)}<span>${esc(extractLabel)}</span>
          </button>
          <button class="btn-ghost btn-icon ${state.inspectorOpen ? 'active-pill' : ''}" id="cmd-inspector" title="${esc(t('cmd.inspectorTip'))}">
            <span class="ic">${IC.inspector(15)}</span>
          </button>
          <button class="btn-ghost" id="cmd-lang" title="${esc(t('cmd.langTip'))}">
            <span>${esc(i18n.shortLabel())}</span>
            <span class="lang-chev">${IC.chevDown(10)}</span>
          </button>
          <button class="btn-ghost btn-icon" id="cmd-docs" title="${esc(t('cmd.docsTip'))}">
            <span class="ic">${IC.book(15)}</span>
          </button>
          <button class="btn-ghost btn-icon" id="cmd-theme" title="${esc(t('cmd.themeTip'))}">
            <span class="ic">${state.theme === 'dark' ? IC.sun(15) : IC.moon(15)}</span>
          </button>
        </div>
      `;
    }

    const bind = (id, fn) => {
      const b = document.getElementById(id);
      if (b) b.addEventListener('click', fn);
    };
    bind('cmd-shell', () => doToggleShell());
    bind('cmd-sidebar', () => {
      state.sidebarOpen = !state.sidebarOpen;
      renderCommandBar();
      renderWorkspace();
    });
    bind('cmd-inspector', () => {
      state.inspectorOpen = !state.inspectorOpen;
      renderCommandBar();
      renderWorkspace();
    });
    bind('cmd-convert', () => openConvertCurrentArchive());
    bind('cmd-extract', () => doExtract(state.selected.size > 0));
    bind('cmd-append', (ev) => {
      ev.stopPropagation();
      const menu = document.getElementById('context-menu');
      if (menu && !menu.classList.contains('hidden') && menu.dataset.owner === 'append') {
        hideContextMenu();
      } else {
        showAppendMenu(ev.currentTarget);
      }
    });
    bind('cmd-lang', (ev) => {
      ev.stopPropagation();
      const menu = document.getElementById('context-menu');
      if (menu && !menu.classList.contains('hidden') && menu.dataset.owner === 'lang') {
        hideContextMenu();
      } else {
        showLangMenu(ev.currentTarget);
      }
    });
    bind('cmd-docs', () => openDocs(''));
    bind('cmd-theme', () => applyTheme(state.theme === 'dark' ? 'light' : 'dark'));

    if (!hasArc) return;

    bind('nav-up', goUpDir);
    el.querySelectorAll('.crumb-btn').forEach((btn) => {
      btn.addEventListener('click', () => enterDir(btn.dataset.dir || ''));
    });

    const input = document.getElementById('search-input');
    const clearBtn = document.getElementById('search-clear');
    if (wasSearchFocused && input) {
      input.focus();
      if (prevSelStart !== null && prevSelEnd !== null) {
        try { input.setSelectionRange(prevSelStart, prevSelEnd); } catch {}
      }
    }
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

    bind('search-clear', clearSearch);
    bind('tog-content', () => {
      state.searchContent = !state.searchContent;
      if (state.searchQuery.trim()) {
        doSearch();
      } else {
        renderCommandBar();
        renderWorkspace();
      }
    });
    bind('tog-regex', () => {
      state.searchRegex = !state.searchRegex;
      renderCommandBar();
      if (state.searchQuery.trim() && state.searchContent) doSearch();
    });
    bind('tog-case', () => {
      state.searchIcase = !state.searchIcase;
      renderCommandBar();
      if (state.searchQuery.trim() && state.searchContent) doSearch();
    });
  }

  /* ---------------- Rendering: Nav / Breadcrumb + Search ---------------- */

  function renderNavBar() {
    renderCommandBar();
  }

  function enterDir(dir) {
    state.curDir = dir;
    ensureAncestorsExpanded(dir);
    state.selected.clear();
    state.focusedKey = null;
    state.searchReport = null;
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
    const inspectorHtml = state.inspectorOpen ? renderInspectorHtml() : '';

    ws.innerHTML = `${sidebarHtml}<section class="content-pane">${mainHtml}</section>${inspectorHtml}`;
    bindWorkspaceEvents(ws);
    if (state.inspectorOpen) {
      const inspEl = ws.querySelector('#inspector-pane');
      if (inspEl) bindInspectorEvents(inspEl);
    }
  }

  function refreshInspector() {
    if (!state.archive || !state.inspectorOpen) return;
    const oldEl = document.getElementById('inspector-pane');
    if (!oldEl) return;
    const wrap = document.createElement('div');
    wrap.innerHTML = renderInspectorHtml().trim();
    const nextEl = wrap.firstElementChild;
    if (!nextEl) return;
    oldEl.replaceWith(nextEl);
    bindInspectorEvents(nextEl);
  }

  function renderWelcomeHtml() {
    const recentHtml = state.recent.length > 0 ? `
      <div class="recent-panel">
        <div class="recent-head">
          <span>${esc(t('welcome.recent'))}</span>
          <button class="btn-ghost btn-sm" id="welcome-clear-recent" style="height:22px;color:var(--text-muted)">${esc(t('common.clear'))}</button>
        </div>
        <div class="recent-list">
          ${state.recent.map((r, i) => `
            <button class="recent-item" data-recent-idx="${i}">
              <span class="recent-ic">${r.isRemote ? IC.globe(16) : IC.archive(16)}</span>
              <div class="recent-meta">
                <div class="recent-name-row">
                  <span class="recent-name">${esc(r.name)}</span>
                  ${r.isRemote
                    ? `<span class="recent-tag">${esc(t('welcome.remoteBadge'))}</span>`
                    : (r.tier ? `<span class="recent-tag mono">${esc(r.tier)}</span>` : '')
                  }
                </div>
                <div class="recent-path mono">${esc(r.path)}</div>
              </div>
              <span class="mono" style="font-size:11.5px;color:var(--text-muted);flex-shrink:0">${esc(formatBytes(r.size))}</span>
            </button>
          `).join('')}
        </div>
      </div>
    ` : '';

    return `
      <div class="welcome-view">
        <div class="welcome-container">
          <div class="welcome-logo">${IC.logo(34)}</div>
          <h1 class="welcome-title">${esc(t('app.name'))}</h1>
          <p class="welcome-sub">${esc(t('welcome.subtitle')).replace(/\n/g, '<br/>')}</p>
          <div class="welcome-actions">
            <button class="btn-primary" id="welcome-pack">${IC.newPack(15)}<span>${esc(t('welcome.newPack'))}</span></button>
            <button class="btn-std" id="welcome-open"><span class="ic">${IC.open(15)}</span><span>${esc(t('welcome.open'))}</span></button>
            <button class="btn-std" id="welcome-remote"><span class="ic">${IC.globe(15)}</span><span>${esc(t('welcome.remote'))}</span></button>
            <button class="btn-std" id="welcome-multi-search"><span class="ic">${IC.multiSearch(15)}</span><span>${esc(t('welcome.multiSearch'))}</span></button>
          </div>
          <div class="welcome-drop-hint">
            <span>${esc(t('drop.sub'))}</span>
            <button type="button" id="welcome-merge-vol">${esc(t('cmd.mergeVol'))}</button>
          </div>
          ${recentHtml}
        </div>
      </div>
    `;
  }

  function bindWelcomeEvents(ws) {
    ws.querySelector('#welcome-open')?.addEventListener('click', () => doPickAndOpen());
    ws.querySelector('#welcome-remote')?.addEventListener('click', () => openRemoteModal(''));
    ws.querySelector('#welcome-multi-search')?.addEventListener('click', () => openMultiSearchModal());
    ws.querySelector('#welcome-pack')?.addEventListener('click', () => openPackModal([]));
    ws.querySelector('#welcome-merge-vol')?.addEventListener('click', () => doMergeVolumes(null));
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
    const busy = state.busy;
    const { nodes: tree, childrenMap } = computeDirTree(arc.files || []);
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
        <div class="sidebar-section-head" style="padding-top:2px">
          <span class="sidebar-section-title">${esc(t('sidebar.workspace'))}</span>
        </div>
        <div class="sidebar-nav">
          <button class="nav-rail-btn" id="sb-new-pack" ${busy ? 'disabled' : ''}>
            <span class="ic">${IC.newPack(14)}</span><span>${esc(t('welcome.newPack'))}</span>
          </button>
          <button class="nav-rail-btn" id="sb-open" ${busy ? 'disabled' : ''}>
            <span class="ic">${IC.open(14)}</span><span>${esc(t('welcome.open'))}</span>
          </button>
          <button class="nav-rail-btn" id="sb-open-remote" ${busy ? 'disabled' : ''} title="${esc(t('cmd.remoteTip'))}">
            <span class="ic">${IC.globe(14)}</span><span>${esc(t('cmd.remoteArchive'))}</span>
          </button>
          <button class="nav-rail-btn" id="sb-multi-search" ${busy ? 'disabled' : ''} title="${esc(t('cmd.multiSearchTip'))}">
            <span class="ic">${IC.multiSearch(14)}</span><span>${esc(t('cmd.multiSearch'))}</span>
          </button>
        </div>

        <div class="sidebar-sep"></div>

        <div class="sidebar-section-head">
          <span class="sidebar-section-title">${esc(t('sidebar.structure'))}</span>
          ${hasNested ? `<button type="button" class="sidebar-head-btn" id="tree-toggle-all" title="${esc(allExpanded ? t('sidebar.collapseAllTip') : t('sidebar.expandAllTip'))}">${esc(allExpanded ? t('sidebar.collapseAll') : t('sidebar.expandAll'))}</button>` : ''}
        </div>
        <div class="tree-scroll" id="tree-scroll">
          ${tree.map((node) => {
            const active = !state.searchReport && state.curDir === node.path;
            const padLeft = 6 + Math.min(node.depth, 6) * 14;
            return `
              <div class="tree-item ${active ? 'active' : ''}" role="button" tabindex="0" data-tree-dir="${esc(node.path)}" data-has-children="${node.hasChildren ? '1' : '0'}" style="padding-left:${padLeft}px" title="${esc(node.path || t('sidebar.rootDir'))}">
                <span class="tree-item-label">
                  ${node.hasChildren
                    ? `<button type="button" class="tree-chevron ${node.isExpanded ? 'open' : ''}" data-tree-toggle="${esc(node.path)}" title="${esc(node.isExpanded ? t('sidebar.collapseSubTip') : t('sidebar.expandSubTip'))}">${IC.chevRight(11)}</button>`
                    : `<span class="tree-chevron-spacer"></span>`
                  }
                  ${fileIcon('folder', 14)}
                  <span class="tree-item-text">${esc(node.name)}</span>
                </span>
                <span class="tree-item-count mono">${node.count}</span>
              </div>
            `;
          }).join('')}
        </div>
      </aside>
    `;
  }

  function resolveInspectorRow() {
    const rows = computeVisibleRows();
    if (state.focusedKey) {
      const hit = rows.find((r) => (r.kind === 'folder' ? r.fullPath : r.entry.path) === state.focusedKey);
      if (hit) return hit;
    }
    if (state.selected.size === 1) {
      const only = Array.from(state.selected)[0];
      const hit = rows.find((r) => (r.kind === 'folder' ? r.fullPath : r.entry.path) === only);
      if (hit) return hit;
    }
    return null;
  }

  function renderInspectorHtml() {
    const arc = state.archive;
    const isMizar = arc.kind === 'mizar';
    const isMulti = isMizar && !!arc.is_multi_scope;
    const isRemote = isMizar && !!arc.is_remote;
    const isSplit = isMizar && (arc.volume_count || 1) > 1;
    const isEncrypted = isMizar && !!arc.is_encrypted;
    const canMutate = isMizar && arc.viewing_latest && !isMulti && !isRemote && !isSplit;
    const busy = state.busy;

    // Card 1: Contextual Selected / Focused Item Card
    let itemCardHtml = '';
    if (state.selected.size > 1 && isMizar) {
      const selSet = state.selected;
      let totalBytes = 0;
      for (const f of arc.files || []) {
        if (selSet.has(f.path)) {
          totalBytes += Number(f.size) || 0;
        } else {
          for (const k of selSet) {
            if (f.path.startsWith(k + '/')) {
              totalBytes += Number(f.size) || 0;
              break;
            }
          }
        }
      }
      itemCardHtml = `
        <div class="insp-card">
          <div class="insp-item-head">
            ${IC.archive(28)}
            <div class="insp-item-meta">
              <div class="insp-fn">${esc(t('inspector.multiSelected', { count: selSet.size }))}</div>
              <div class="insp-sub mono">${esc(formatBytes(totalBytes))}</div>
            </div>
          </div>
          <div class="insp-btns">
            <button class="ib-pri" id="insp-extract-sel" ${busy ? 'disabled' : ''}>${IC.extract(13)}<span>${esc(t('common.extract'))}</span></button>
            <button class="ib-std" id="insp-clear-sel">${esc(t('common.deselectAll'))}</button>
          </div>
          ${canMutate ? `<button class="ib-del" id="insp-remove-sel" ${busy ? 'disabled' : ''}>${IC.trash(13)}<span>${esc(t('inspector.removeItem'))}</span></button>` : ''}
        </div>
      `;
    } else {
      const row = resolveInspectorRow();
      if (row && row.kind === 'folder') {
        itemCardHtml = `
          <div class="insp-card">
            <div class="insp-item-head">
              ${fileIcon('folder', 32)}
              <div class="insp-item-meta">
                <div class="insp-fn" title="${esc(row.fullPath)}">${esc(row.name)}</div>
                <div class="insp-sub mono">${esc(t('table.folderItems', { count: row.itemCount }))} · ${esc(formatFileKind('folder'))}</div>
              </div>
            </div>
            <div class="insp-btns ${isMizar ? '' : 'single'}">
              <button class="ib-pri" id="insp-enter-dir" data-dir="${esc(row.fullPath)}">${IC.open(13)}<span>${esc(t('table.enter'))}</span></button>
              ${isMizar ? `<button class="ib-std" id="insp-extract-dir" data-dir="${esc(row.fullPath)}" ${busy ? 'disabled' : ''}>${IC.extract(13)}<span>${esc(t('common.extract'))}</span></button>` : ''}
            </div>
            ${canMutate ? `<button class="ib-del" id="insp-remove-one" data-key="${esc(row.fullPath)}" ${busy ? 'disabled' : ''}>${IC.trash(13)}<span>${esc(t('inspector.removeItem'))}</span></button>` : ''}
          </div>
        `;
      } else if (row && row.kind === 'file') {
        const e = row.entry;
        const isImg = e.file_kind === 'image';
        const isDoc = ['word', 'excel', 'ppt', 'pdf', 'doc'].includes(e.file_kind);
        let primaryBtn = '';
        if (isImg) {
          primaryBtn = `<button class="ib-pri" id="insp-view-img" data-path="${esc(e.path)}" title="${esc(t('table.viewImgTip'))}">${IC.eye(13)}<span>${esc(t('table.viewImg'))}</span></button>`;
        } else if (isDoc) {
          primaryBtn = `<button class="ib-pri" id="insp-open-native" data-path="${esc(e.path)}" title="${esc(t('table.openDocTip'))}">${IC.ext(13)}<span>${esc(t('common.open'))}</span></button>`;
        } else if (e.is_text) {
          primaryBtn = `<button class="ib-pri" id="insp-preview-text" data-path="${esc(e.path)}">${IC.eye(13)}<span>${esc(t('common.preview'))}</span></button>`;
        }
        itemCardHtml = `
          <div class="insp-card">
            <div class="insp-item-head">
              ${fileIcon(e.file_kind, 32)}
              <div class="insp-item-meta">
                <div class="insp-fn" title="${esc(e.path)}">${esc(row.name)}</div>
                <div class="insp-sub mono">${esc(formatBytes(e.size))} · ${esc(formatFileKind(e.file_kind))}</div>
              </div>
            </div>
            <div class="insp-btns ${primaryBtn ? '' : 'single'}">
              ${primaryBtn}
              <button class="ib-std" id="insp-extract-one" data-path="${esc(e.path)}" ${busy ? 'disabled' : ''}>${IC.extract(13)}<span>${esc(t('common.extract'))}</span></button>
            </div>
            ${isImg ? `<button class="ib-std" id="insp-open-native" data-path="${esc(e.path)}" style="width:100%">${IC.ext(13)}<span>${esc(t('ctx.openNative'))}</span></button>` : ''}
            ${canMutate ? `<button class="ib-del" id="insp-remove-one" data-key="${esc(e.path)}" ${busy ? 'disabled' : ''}>${IC.trash(13)}<span>${esc(t('inspector.removeItem'))}</span></button>` : ''}
          </div>
        `;
      } else {
        itemCardHtml = `
          <div class="insp-card">
            <div class="insp-empty-hint">${esc(t('inspector.emptyHint'))}</div>
          </div>
        `;
      }
    }

    // Card 2: Archive Overview Card
    const ratioNum = arc.raw_total > 0 ? (arc.archive_size / arc.raw_total) * 100 : 100;
    const ratioStr = ratioNum.toFixed(1);
    const barPct = Math.max(2, Math.min(100, ratioNum)).toFixed(1);

    const extraKv = [];
    if (isMizar && arc.is_multi_scope && arc.access_label) {
      extraKv.push(`<div class="kv-item"><div class="kv-k">${esc(t('sidebar.activeKey'))}</div><div class="kv-v accent" title="${esc((arc.access_scopes || []).join(', '))}">${esc(arc.access_label)}</div></div>`);
    }
    if ((arc.volume_count || 1) > 1) {
      extraKv.push(`<div class="kv-item"><div class="kv-k">${esc(t('sidebar.volumes'))}</div><div class="kv-v mono accent">${esc(t('sidebar.volumesVal', { count: arc.volume_count }))}</div></div>`);
    }
    if (state.mountedDrive) {
      extraKv.push(`<div class="kv-item"><div class="kv-k">${esc(t('sidebar.virtualDrive'))}</div><div class="kv-v mono ok">${esc(state.mountedDrive.drive_root)}</div></div>`);
    }
    if (arc.is_remote && arc.remote_stats) {
      extraKv.push(`<div class="kv-item"><div class="kv-k">${esc(t('sidebar.netTransfer'))}</div><div class="kv-v mono accent" title="${esc(t('sidebar.netSavedTip', { pct: calcSavedPct(arc.remote_stats) }))}">${esc(formatBytes(arc.remote_stats.bytes_downloaded))}</div></div>`);
    }

    const overviewCardHtml = `
      <div class="insp-card">
        <div class="insp-title">${esc(t('inspector.overview'))}</div>
        <div class="ratio-row">
          <span class="ratio-big mono">${ratioStr}%</span>
          <span class="ratio-sub mono">${esc(formatBytes(arc.archive_size))} / ${esc(formatBytes(arc.raw_total))}</span>
        </div>
        <div class="ratio-track"><div class="ratio-fill" style="width:${barPct}%"></div></div>
        <div class="kv-grid">
          <div class="kv-item"><div class="kv-k">${esc(t('sidebar.tier'))}</div><div class="kv-v">${esc(formatTier(arc))}</div></div>
          <div class="kv-item"><div class="kv-k">${esc(t('sidebar.encryption'))}</div><div class="kv-v">${esc(formatEncryption(arc))}</div></div>
          ${isMizar ? `
            <div class="kv-item"><div class="kv-k">${esc(t('sidebar.snapshot'))}</div><div class="kv-v mono">v${arc.active_version} / ${arc.total_snapshots}</div></div>
            <div class="kv-item"><div class="kv-k">${esc(t('inspector.index'))}</div><div class="kv-v ${arc.has_index ? 'ok' : ''}">${esc(arc.has_index ? t('inspector.indexOn') : t('inspector.indexOff'))}</div></div>
          ` : ''}
          ${extraKv.join('')}
        </div>
      </div>
    `;

    // Section 3: 2x2 Archive Tool Grid
    let toolGridHtml = '';
    if (isMizar) {
      let firstBtn = '';
      if (state.supportsVirtualMount) {
        firstBtn = state.mountedDrive
          ? `<button class="tg-btn success-pill" id="insp-mount-menu" ${busy ? 'disabled' : ''} title="${esc(t('cmd.mountedTip'))}"><span class="ic">${IC.drive(14)}</span><span>${esc(t('cmd.mounted', { root: state.mountedDrive.drive_root }))}</span></button>`
          : `<button class="tg-btn" id="insp-mount" ${busy ? 'disabled' : ''} title="${esc(t('cmd.mountTip'))}"><span class="ic">${IC.drive(14)}</span><span>${esc(t('cmd.mount'))}</span></button>`;
      } else {
        firstBtn = `<button class="tg-btn" id="insp-conv-any" ${busy || isRemote ? 'disabled' : ''} title="${esc(isRemote ? t('cmd.convertDisabledRemote') : t('cmd.convertTip'))}"><span class="ic">${IC.convert(14)}</span><span>${esc(t('cmd.convert'))}</span></button>`;
      }

      let secondBtn = '';
      if (isEncrypted) {
        if (isMulti && isRemote) {
          secondBtn = `<button class="tg-btn active-pill" id="insp-switch-key" ${busy ? 'disabled' : ''} title="${esc(t('cmd.switchKeyTip'))}"><span class="ic">${IC.key(14)}</span><span>${esc(t('cmd.switchKey'))}</span></button>`;
        } else {
          secondBtn = `<button class="tg-btn ${isMulti ? 'active-pill' : ''}" id="insp-keys" ${busy || isRemote ? 'disabled' : ''} title="${esc(isRemote ? t('cmd.keysTipRemote') : isMulti ? t('cmd.keysTipMulti') : t('cmd.keysTipSingle'))}"><span class="ic">${IC.key(14)}</span><span>${esc(isMulti ? t('cmd.keys') : t('cmd.passwd'))}</span></button>`;
        }
      } else {
        secondBtn = `<button class="tg-btn" id="insp-verify" ${busy ? 'disabled' : ''} title="${esc(t('ctx.verify'))}"><span class="ic">${IC.shield(14)}</span><span>${esc(t('cmd.verify'))}</span></button>`;
      }

      toolGridHtml = `
        <div class="tool-grid">
          ${firstBtn}
          ${secondBtn}
          <button class="tg-btn" id="insp-history" ${busy ? 'disabled' : ''} title="${esc(t('cmd.historyTip'))}"><span class="ic">${IC.history(14)}</span><span>${esc(t('cmd.history'))}</span></button>
          <button class="tg-btn" id="insp-tools" ${busy ? 'disabled' : ''} title="${esc(t('cmd.toolsTip'))}"><span class="ic">${IC.more(14)}</span><span>${esc(t('cmd.tools'))}</span></button>
        </div>
      `;
    } else {
      toolGridHtml = `
        <div class="tool-grid">
          <button class="tg-btn" id="insp-conv-mzb" ${busy ? 'disabled' : ''} title="${esc(t('cmd.convMzbTip'))}"><span class="ic">${IC.convert(14)}</span><span>${esc(t('cmd.convMzb'))}</span></button>
          <button class="tg-btn" id="insp-conv-mzx" ${busy ? 'disabled' : ''} title="${esc(t('cmd.convMzxTip'))}"><span class="ic">${IC.convert(14)}</span><span>${esc(t('cmd.convMzx'))}</span></button>
          <button class="tg-btn" id="insp-conv-any" ${busy ? 'disabled' : ''} title="${esc(t('cmd.convertTip'))}"><span class="ic">${IC.convert(14)}</span><span>${esc(t('cmd.convert'))}</span></button>
          <button class="tg-btn" id="insp-info" ${busy ? 'disabled' : ''}><span class="ic">${IC.info(14)}</span><span>${esc(t('cmd.properties'))}</span></button>
        </div>
      `;
    }

    return `
      <aside class="inspector" id="inspector-pane">
        ${itemCardHtml}
        ${overviewCardHtml}
        ${toolGridHtml}
        ${state.supportsShellIntegration ? `
          <div class="insp-foot">
            <button class="insp-shell-btn" id="insp-shell" title="${esc(t('cmd.shellTip'))}">
              <span class="insp-shell-l">
                <span class="shell-dot ${state.previewPaneEnabled ? 'on' : ''}"></span>
                <span>${esc(t('cmd.shell', { state: state.previewPaneEnabled ? t('common.on') : t('common.off') }))}</span>
              </span>
              <span class="insp-shell-r">${esc(t('inspector.toggle'))}</span>
            </button>
          </div>
        ` : ''}
      </aside>
    `;
  }

  function bindInspectorEvents(el) {
    el.querySelector('#insp-extract-sel')?.addEventListener('click', () => doExtract(true));
    el.querySelector('#insp-clear-sel')?.addEventListener('click', () => {
      state.selected.clear();
      renderCommandBar();
      renderWorkspace();
      renderStatus();
    });
    el.querySelector('#insp-remove-sel')?.addEventListener('click', () => doRemoveSelected());
    el.querySelector('#insp-enter-dir')?.addEventListener('click', (ev) => {
      enterDir(ev.currentTarget.dataset.dir || '');
    });
    el.querySelector('#insp-extract-dir')?.addEventListener('click', (ev) => {
      const dir = ev.currentTarget.dataset.dir || '';
      if (!dir) return;
      state.selected = new Set([dir]);
      doExtract(true);
    });
    el.querySelector('#insp-view-img')?.addEventListener('click', (ev) => {
      doPreviewImage(ev.currentTarget.dataset.path || '');
    });
    el.querySelector('#insp-open-native')?.addEventListener('click', (ev) => {
      doOpenNative(ev.currentTarget.dataset.path || '');
    });
    el.querySelector('#insp-preview-text')?.addEventListener('click', (ev) => {
      doPreviewText(ev.currentTarget.dataset.path || '', null);
    });
    el.querySelector('#insp-extract-one')?.addEventListener('click', (ev) => {
      doExtractSingle(ev.currentTarget.dataset.path || '');
    });
    el.querySelector('#insp-remove-one')?.addEventListener('click', (ev) => {
      const k = ev.currentTarget.dataset.key || '';
      if (k) doRemoveSelected([k]);
    });

    el.querySelector('#insp-mount')?.addEventListener('click', () => doMountDrive(null));
    el.querySelector('#insp-mount-menu')?.addEventListener('click', (ev) => {
      ev.stopPropagation();
      const menu = document.getElementById('context-menu');
      if (menu && !menu.classList.contains('hidden') && menu.dataset.owner === 'mount') {
        hideContextMenu();
      } else {
        showMountMenu(ev.currentTarget);
      }
    });
    el.querySelector('#insp-keys')?.addEventListener('click', () => openKeysModal());
    el.querySelector('#insp-switch-key')?.addEventListener('click', () => {
      if (!state.archive) return;
      openPasswordModal({
        mode: state.archive.is_remote ? 'open_remote' : 'open',
        title: t('pw.titleSwitch'),
        hint: t('pw.hintSwitch'),
        targetPath: state.archive.path,
        errorMsg: null,
      });
    });
    el.querySelector('#insp-verify')?.addEventListener('click', () => doVerify());
    el.querySelector('#insp-history')?.addEventListener('click', () => openHistoryModal());
    el.querySelector('#insp-tools')?.addEventListener('click', (ev) => {
      ev.stopPropagation();
      const menu = document.getElementById('context-menu');
      if (menu && !menu.classList.contains('hidden') && menu.dataset.owner === 'tools') {
        hideContextMenu();
      } else {
        showToolsMenu(ev.currentTarget);
      }
    });
    el.querySelector('#insp-conv-mzb')?.addEventListener('click', () => doConvertLegacy('balanced'));
    el.querySelector('#insp-conv-mzx')?.addEventListener('click', () => doConvertLegacy('extreme'));
    el.querySelector('#insp-conv-any')?.addEventListener('click', () => openConvertCurrentArchive());
    el.querySelector('#insp-info')?.addEventListener('click', () => openInfoModal());
    el.querySelector('#insp-extract-all')?.addEventListener('click', () => doExtract(false));
    el.querySelector('#insp-shell')?.addEventListener('click', () => doToggleShell());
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
        <span>${esc(t('banner.remote', {
          total: formatBytes(st.total_size),
          downloaded: formatBytes(st.bytes_downloaded),
          pct: calcSavedPct(st),
          requests: st.requests,
          cacheHits: st.cache_hits,
        }))}</span>
        <button class="banner-link" id="btn-banner-remote-open">${esc(t('banner.remoteSwitch'))}</button>
      </div>
    `;
  }

  function renderMountedBannerHtml() {
    const md = state.mountedDrive;
    if (!md) return '';
    return `
      <div class="banner-bar success">
        <span>${esc(t('banner.mounted', { root: md.drive_root, count: md.file_count }))}</span>
        <div class="banner-actions">
          <button class="banner-link" id="btn-banner-open-drive">${esc(t('banner.openDrive', { root: md.drive_root }))}</button>
          <button class="banner-link" id="btn-banner-unmount">${esc(t('banner.unmount'))}</button>
        </div>
      </div>
    `;
  }

  function renderVolumeBannerHtml(arc) {
    if (!arc || (arc.volume_count || 1) <= 1) return '';
    return `
      <div class="banner-bar">
        <span>${esc(t('banner.volume', { count: arc.volume_count }))}</span>
        <button class="banner-link" id="btn-banner-merge-vol">${esc(t('banner.mergeVol'))}</button>
      </div>
    `;
  }

  function renderSearchResultsHtml() {
    const rep = state.searchReport;
    const ms = (rep.elapsed_us / 1000).toFixed(2);
    const mode = rep.used_index ? t('search.modeIndex') : t('search.modeScan');

    const banner = `
      ${renderMountedBannerHtml()}
      ${renderRemoteBannerHtml(state.archive)}
      ${renderVolumeBannerHtml(state.archive)}
      <div class="banner-bar">
        <span>${esc(t('search.banner', {
          hits: rep.hits.length,
          scanned: rep.candidate_chunks,
          total: rep.total_chunks,
          mode,
          ms,
        }))}</span>
        <button class="banner-link" id="search-back-btn">${esc(t('search.backToFiles'))}</button>
      </div>
    `;

    if (rep.hits.length === 0) {
      return `${banner}<div class="empty-state"><div>${esc(t('search.noHits'))}</div></div>`;
    }

    return `
      ${banner}
      <div class="table-header search-grid">
        <div>${esc(t('search.colFile'))}</div>
        <div style="text-align:right;padding-right:12px">${esc(t('search.colLine'))}</div>
        <div>${esc(t('search.colSnippet'))}</div>
        <div style="text-align:right">${esc(t('search.colAction'))}</div>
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
              <button class="row-act" data-hit-open="${i}">${esc(h.is_native_doc ? t('search.openNative') : t('common.preview'))}</button>
              <button class="row-act muted" data-hit-extract="${i}">${esc(t('common.extract'))}</button>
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
            <span>${esc(t('banner.masterKey', { label: arc.access_label }))}</span>
            <div class="banner-actions">
              ${canManageKeys ? `<button class="banner-link" id="btn-banner-manage-keys">${esc(t('banner.manageKeys'))}</button>` : ''}
              <button class="banner-link" id="btn-banner-switch-key">${esc(t('banner.switchOtherKey'))}</button>
            </div>
          </div>
        `;
      } else {
        const scopesText = (arc.access_scopes || []).join(', ') || '*';
        bannerHtml += `
          <div class="banner-bar warn">
            <span>${esc(t('banner.scopedKey', { label: arc.access_label, scopes: scopesText }))}</span>
            <div class="banner-actions">
              ${canManageKeys ? `<button class="banner-link" id="btn-banner-manage-keys">${esc(t('banner.passwdManage'))}</button>` : ''}
              <button class="banner-link" id="btn-banner-switch-key">${esc(t('cmd.switchKey'))}</button>
            </div>
          </div>
        `;
      }
    }
    if (isMizar && !arc.viewing_latest) {
      bannerHtml += `
        <div class="banner-bar warn">
          <span>${esc(t('banner.history', { active: arc.active_version, total: arc.total_snapshots }))}</span>
          <button class="banner-link" id="btn-back-latest">${esc(t('banner.backLatest', { total: arc.total_snapshots }))}</button>
        </div>
      `;
    }

    const allChecked = rows.length > 0 && rows.every((r) => {
      const k = r.kind === 'folder' ? r.fullPath : r.entry.path;
      return state.selected.has(k);
    });

    if (rows.length === 0) {
      return `${bannerHtml}<div class="empty-state"><div>${esc(t('table.empty'))}</div></div>`;
    }

    const sortArrow = (col) =>
      state.sortBy === col ? `<span class="sort-arrow">${state.sortDir === 'asc' ? '▲' : '▼'}</span>` : '';

    return `
      ${bannerHtml}
      <div class="table-header browse-grid">
        <div>
          <button class="chk-btn ${allChecked ? 'checked' : ''}" id="chk-all" title="${esc(t('table.selectAllTip'))}">${allChecked ? IC.check() : ''}</button>
        </div>
        <div>
          <button class="th-sort ${state.sortBy === 'name' ? 'active' : ''}" data-sort="name">${esc(t('table.name'))}${sortArrow('name')}</button>
        </div>
        <div style="display:flex;justify-content:flex-end;padding-right:16px">
          <button class="th-sort right ${state.sortBy === 'size' ? 'active' : ''}" data-sort="size">${esc(t('table.size'))}${sortArrow('size')}</button>
        </div>
        <div>
          <button class="th-sort ${state.sortBy === 'type' ? 'active' : ''}" data-sort="type">${esc(t('table.type'))}${sortArrow('type')}</button>
        </div>
      </div>
      <div class="table-scroll" id="file-table-scroll">
        ${rows.map((r, idx) => {
          if (r.kind === 'folder') {
            const key = r.fullPath;
            const checked = state.selected.has(key);
            const focused = state.focusedKey === key;
            return `
              <div class="file-row browse-grid ${checked || focused ? 'selected' : ''} ${focused ? 'focused' : ''}" data-row-idx="${idx}" data-key="${esc(key)}" data-is-folder="1">
                <div>
                  <button class="chk-btn ${checked ? 'checked' : ''}" data-chk="${esc(key)}">${checked ? IC.check() : ''}</button>
                </div>
                <div class="cell-name">
                  ${fileIcon('folder', 17)}
                  <span class="cell-name-text folder" title="${esc(r.name)}">${esc(r.name)}</span>
                </div>
                <div class="cell-size mono">${esc(t('table.folderItems', { count: r.itemCount }))}</div>
                <div class="cell-type">${esc(formatFileKind('folder'))}</div>
              </div>
            `;
          }
          const e = r.entry;
          const key = e.path;
          const checked = state.selected.has(key);
          const focused = state.focusedKey === key;
          return `
            <div class="file-row browse-grid ${checked || focused ? 'selected' : ''} ${focused ? 'focused' : ''}" data-row-idx="${idx}" data-key="${esc(key)}" data-is-folder="0">
              <div>
                <button class="chk-btn ${checked ? 'checked' : ''}" data-chk="${esc(key)}">${checked ? IC.check() : ''}</button>
              </div>
              <div class="cell-name">
                ${fileIcon(e.file_kind, 17)}
                <span class="cell-name-text" title="${esc(e.path)}">${esc(r.name)}</span>
              </div>
              <div class="cell-size mono">${esc(formatBytes(e.size))}</div>
              <div class="cell-type">${esc(formatFileKind(e.file_kind))}</div>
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
    ws.querySelector('#sb-new-pack')?.addEventListener('click', () => openPackModal([]));
    ws.querySelector('#sb-open')?.addEventListener('click', () => doPickAndOpen());
    ws.querySelector('#sb-open-remote')?.addEventListener('click', () => {
      openRemoteModal(state.archive && state.archive.is_remote ? state.archive.path : '');
    });
    ws.querySelector('#sb-multi-search')?.addEventListener('click', () => openMultiSearchModal());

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
        title: t('pw.titleSwitch'),
        hint: t('pw.hintSwitch'),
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
        setStatus(t('status.switchLatest', { ver: state.archive.total_snapshots }), 'success');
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
    const rerenderKeepingScroll = () => {
      const scrollEl = document.getElementById('file-table-scroll');
      const savedTop = scrollEl ? scrollEl.scrollTop : 0;
      renderCommandBar();
      renderWorkspace();
      renderStatus();
      const nextScroll = document.getElementById('file-table-scroll');
      if (nextScroll) nextScroll.scrollTop = savedTop;
    };

    const selectRangeTo = (targetIdx, additive = false) => {
      if (!additive) state.selected.clear();
      const anchorKey = state.selectionAnchorKey || state.focusedKey;
      let anchorIdx = rows.findIndex((r) => rowKey(r) === anchorKey);
      if (anchorIdx < 0) anchorIdx = targetIdx;
      const lo = Math.min(anchorIdx, targetIdx);
      const hi = Math.max(anchorIdx, targetIdx);
      for (let i = lo; i <= hi; i++) {
        state.selected.add(rowKey(rows[i]));
      }
    };

    ws.querySelectorAll('[data-sort]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const col = btn.dataset.sort;
        if (state.sortBy === col) {
          state.sortDir = state.sortDir === 'asc' ? 'desc' : 'asc';
        } else {
          state.sortBy = col;
          state.sortDir = col === 'size' ? 'desc' : 'asc';
        }
        renderWorkspace();
      });
    });

    ws.querySelector('#chk-all')?.addEventListener('click', () => {
      const allSelected = rows.length > 0 && rows.every((r) => state.selected.has(rowKey(r)));
      state.selected.clear();
      if (!allSelected) {
        for (const r of rows) {
          state.selected.add(rowKey(r));
        }
      }
      rerenderKeepingScroll();
    });

    ws.querySelectorAll('[data-chk]').forEach((btn) => {
      btn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        const k = btn.dataset.chk;
        const idx = rows.findIndex((r) => rowKey(r) === k);
        if (ev.shiftKey && idx >= 0) {
          selectRangeTo(idx, true);
        } else {
          if (state.selected.has(k)) state.selected.delete(k);
          else state.selected.add(k);
          state.selectionAnchorKey = k;
        }
        state.focusedKey = k;
        rerenderKeepingScroll();
      });
    });

    ws.querySelectorAll('[data-row-idx]').forEach((rowEl) => {
      const idx = Number(rowEl.dataset.rowIdx);
      const r = rows[idx];
      if (!r) return;
      const key = rowKey(r);

      rowEl.addEventListener('mousedown', (ev) => {
        if (!state.supportsDragOut || ev.button !== 0 || ev.target.closest('button')) return;
        const startX = ev.clientX;
        const startY = ev.clientY;
        const onMove = (mv) => {
          const dx = mv.clientX - startX;
          const dy = mv.clientY - startY;
          if (Math.hypot(dx, dy) < 7) return;
          cleanup();
          const dragPaths = state.selected.has(key) && state.selected.size > 0
            ? Array.from(state.selected)
            : [key];
          rowEl.classList.add('dragging-out');
          doDragOutRows(dragPaths).finally(() => {
            rowEl.classList.remove('dragging-out');
          });
        };
        const cleanup = () => {
          window.removeEventListener('mousemove', onMove);
          window.removeEventListener('mouseup', cleanup);
          window.removeEventListener('blur', cleanup);
        };
        window.addEventListener('mousemove', onMove);
        window.addEventListener('mouseup', cleanup);
        window.addEventListener('blur', cleanup);
      });

      rowEl.addEventListener('click', (ev) => {
        if (ev.shiftKey) {
          selectRangeTo(idx, ev.ctrlKey || ev.metaKey);
          state.focusedKey = key;
          rerenderKeepingScroll();
          return;
        }
        if (ev.ctrlKey || ev.metaKey) {
          if (state.selected.has(key)) state.selected.delete(key);
          else state.selected.add(key);
          state.focusedKey = key;
          state.selectionAnchorKey = key;
          rerenderKeepingScroll();
          return;
        }
        state.focusedKey = key;
        state.selectionAnchorKey = key;
        ws.querySelectorAll('.file-row').forEach((x) => {
          const xk = x.dataset.key;
          x.classList.toggle('selected', xk === key || state.selected.has(xk));
          x.classList.toggle('focused', xk === key);
        });
        refreshInspector();
        renderStatus();
      });

      rowEl.addEventListener('dblclick', () => {
        activateRow(r);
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
        { label: t('ctx.appendFiles'), icon: IC.append(14), action: () => doAppend(false) },
        { label: t('ctx.appendFolder'), icon: IC.newPack(14), action: () => doAppend(true) },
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
        { label: t('ctx.openInExplorer', { root }), icon: IC.ext(14), action: () => doOpenMountedDrive() },
        { label: t('ctx.remountDrive'), icon: IC.drive(14), action: () => openMountPickModal() },
        { sep: true },
        { label: t('ctx.unmountDrive', { root }), icon: IC.trash(14), danger: true, action: () => doUnmountDrive() },
      ],
      'mount'
    );
  }

  function showToolsMenu(anchorBtn) {
    const r = anchorBtn.getBoundingClientRect();
    const arc = state.archive;
    const isRemote = !!(arc && arc.is_remote);
    const isSplit = !!arc && (arc.volume_count || 1) > 1;
    const toolItems = [
      {
        label: t('ctx.convertFormat'),
        icon: IC.convert(14),
        disabled: isRemote,
        action: () => openConvertCurrentArchive(),
      },
      { sep: true },
      {
        label: t('ctx.splitArchive'),
        icon: IC.split(14),
        disabled: isRemote || isSplit,
        action: () => openSplitModal(),
      },
      {
        label: isSplit ? t('ctx.mergeCurrent') : t('ctx.mergePick'),
        icon: IC.convert(14),
        action: () => doMergeVolumes(isSplit ? arc.path : null),
      },
    ];
    if (state.supportsVirtualMount) {
      toolItems.push({
        label: t('ctx.mountPick'),
        icon: IC.drive(14),
        action: () => openMountPickModal(),
      });
    }
    toolItems.push(
      { sep: true },
      { label: t('ctx.verify'), icon: IC.shield(14), action: () => doVerify() },
      { label: t('ctx.properties'), icon: IC.info(14), action: () => openInfoModal() }
    );
    showMenuAt(r.left, r.bottom + 4, toolItems, 'tools');
  }

  function showLangMenu(anchorBtn) {
    const r = anchorBtn.getBoundingClientRect();
    const cur = i18n.currentLocale();
    const locales = i18n.listLocales();
    const items = locales.map((loc) => ({
      label: loc.hasOverride
        ? `${loc.nativeName} (${loc.code} · ${t('cmd.langCustomTag')})`
        : `${loc.nativeName} (${loc.code})`,
      icon: loc.code === cur ? IC.check() : '<span style="display:inline-block;width:12px"></span>',
      action: () => { i18n.setLocale(loc.code); },
    }));
    items.push({ sep: true });
    items.push({
      label: t('cmd.langOpenDir'),
      icon: IC.open(14),
      action: async () => {
        try {
          const dir = await invoke('open_locales_dir');
          setStatus(t('status.localesDirOpened', { dir }), 'success');
        } catch (e) {
          setStatus(parseErr(e).message, 'error');
        }
      },
    });
    items.push({
      label: t('cmd.langReload'),
      icon: IC.convert(14),
      action: async () => {
        const list = await i18n.reloadExternal(invoke);
        setStatus(t('status.langReloaded', { count: list.length }), 'success');
      },
    });
    showMenuAt(r.left, r.bottom + 4, items, 'lang');
  }

  function showRowContextMenu(x, y, r) {
    const isMizar = state.archive && state.archive.kind === 'mizar';
    const isSplit = !!state.archive && (state.archive.volume_count || 1) > 1;
    const canMutate = isMizar && state.archive.viewing_latest && !state.archive.is_multi_scope && !state.archive.is_remote && !isSplit;
    const key = r.kind === 'folder' ? r.fullPath : r.entry.path;
    const checked = state.selected.has(key);

    const items = [];
    if (r.kind === 'folder') {
      items.push({ label: t('ctx.openFolder'), icon: IC.open(14), action: () => enterDir(r.fullPath) });
      if (isMizar) {
        items.push({ label: t('ctx.extractFolder'), icon: IC.extract(14), action: () => { state.selected = new Set([key]); doExtract(true); } });
      }
    } else {
      const e = r.entry;
      const isImg = e.file_kind === 'image';
      const isDoc = ['word', 'excel', 'ppt', 'pdf', 'doc'].includes(e.file_kind);
      if (isDoc || isImg) {
        items.push({ label: t('ctx.openNative'), icon: IC.ext(14), action: () => doOpenNative(e.path) });
      }
      if (isImg) {
        items.push({ label: t('ctx.viewImgRam'), icon: IC.eye(14), action: () => doPreviewImage(e.path) });
      }
      if (e.is_text) {
        items.push({ label: t('ctx.previewTextRam'), icon: IC.eye(14), action: () => doPreviewText(e.path, null) });
      }
      items.push({ label: t('ctx.extractSingle'), icon: IC.extract(14), action: () => doExtractSingle(e.path) });
    }

    if (isMizar) {
      items.push({ sep: true });
      items.push({
        label: checked ? t('ctx.uncheck') : t('ctx.check'),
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
        label: t('ctx.removeIncremental'),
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
    left.textContent = state.statusText || t('status.ready');
    left.className = 'status-left' + (state.statusKind === 'success' ? ' success' : state.statusKind === 'error' ? ' error' : '');

    if (!state.archive) {
      right.innerHTML = `<span>Mizar v${esc(state.version)}</span>`;
      return;
    }
    const arc = state.archive;
    const parts = [];
    if (state.selected.size > 0) {
      parts.push(`<span>${esc(t('status.selected', { count: state.selected.size }))}</span>`);
    }
    if (arc.is_multi_scope && arc.access_label) {
      parts.push(`<span style="color:var(--accent-fg)">${esc(t('status.keyTag', { label: arc.access_label }))}</span>`);
    }
    if (state.mountedDrive) {
      parts.push(`<span style="color:var(--success)">${esc(t('status.driveTag', { root: state.mountedDrive.drive_root }))}</span>`);
    }
    if (arc.is_remote && arc.remote_stats) {
      parts.push(`<span style="color:var(--accent-fg)">${esc(t('status.savedTag', { pct: calcSavedPct(arc.remote_stats) }))}</span>`);
    }
    parts.push(`<span>Mizar v${esc(state.version)}</span>`);
    right.innerHTML = parts.join('<span>·</span>');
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
    else if (m.type === 'pack_to') renderPackToModal(backdrop, m);
    else if (m.type === 'extract_to') renderExtractToModal(backdrop, m);
    else if (m.type === 'convert_to') renderConvertToModal(backdrop, m);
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
    else if (m.type === 'security_alert') renderSecurityAlertModal(backdrop, m);
  }

  function renderSecurityAlertModal(backdrop, m) {
    const sevClass = m.severity === 'danger' ? 'sev-danger' : 'sev-warning';
    const iconHtml = m.severity === 'danger' ? IC.shieldAlert(22) : IC.alertTriangle(22);
    const btnClass = m.severity === 'danger' ? 'btn-danger-solid' : 'btn-primary';
    const okLabel = m.autoCloseOnDismiss ? t('alert.closeWindowBtn') : t('alert.ackBtn');
    const shortName = m.targetPath ? (m.targetPath.split(/[\\/]/).pop() || m.targetPath) : '';

    backdrop.innerHTML = `
      <div class="modal-dialog security-alert-dialog ${sevClass}" role="alertdialog" aria-modal="true">
        <div class="sa-hero">
          <div class="sa-icon-badge">${iconHtml}</div>
          <div class="sa-hero-text">
            <div class="sa-title-row">
              <div class="sa-title">${esc(m.title)}</div>
              <span class="sa-badge">${esc(m.badge)}</span>
            </div>
            <div class="sa-sub">${esc(m.sub)}</div>
          </div>
          <button class="btn-ghost btn-icon" id="sa-close" title="${esc(t('common.close'))}">✕</button>
        </div>
        <div class="sa-body">
          ${m.targetPath ? `
            <div>
              <div class="sa-field-label">${esc(t('alert.targetLabel'))}</div>
              <div class="sa-target-box mono" title="${esc(m.targetPath)}">${esc(shortName)}</div>
            </div>
          ` : ''}
          <div>
            <div class="sa-field-label">${esc(t('alert.detailLabel'))}</div>
            <div class="sa-detail-box mono">${esc(m.detail)}</div>
          </div>
          ${m.hint ? `<div class="sa-hint">${esc(m.hint)}</div>` : ''}
        </div>
        <div class="modal-footer">
          ${m.autoCloseOnDismiss ? `<button class="btn-std" id="sa-enter-app">${esc(t('alert.enterAppBtn'))}</button>` : ''}
          <button class="${btnClass}" id="sa-ok">${esc(okLabel)}</button>
        </div>
      </div>
    `;

    const dismissOnly = () => {
      state.modal = null;
      if (state.compactMode) {
        applyCompactMode(false);
        renderAll();
      } else {
        renderModal();
      }
    };
    const dismissPrimary = () => {
      if (m.autoCloseOnDismiss) {
        invoke('close_app_window').catch(() => {});
      } else {
        dismissOnly();
      }
    };
    backdrop.querySelector('#sa-ok')?.addEventListener('click', dismissPrimary);
    backdrop.querySelector('#sa-close')?.addEventListener('click', dismissPrimary);
    backdrop.querySelector('#sa-enter-app')?.addEventListener('click', dismissOnly);
  }

  function renderPackModal(backdrop, m) {
    const isMulti = m.enableEncrypt && m.encMode === 'multi';
    const pwPlaceholder = isMulti ? t('pack.pwMasterPh') : t('pack.pwPh');
    const pw2Placeholder = isMulti ? t('pack.pwMasterConfirmPh') : t('pack.pwConfirmPh');

    const candPathSet = new Set(m.scopeCandidates.map((c) => c.path));
    const scopeKeysHtml = isMulti ? `
      <div class="scope-keys-wrap">
        <div class="summary-row">
          <span class="field-label" style="margin:0">${esc(t('pack.scopeHeader'))}</span>
          <button class="btn-std btn-sm" id="pk-add-key">${esc(t('pack.scopeAddBtn'))}</button>
        </div>
        ${m.scopeCandidates.length === 0 ? `<div class="scope-hint">${esc(t('pack.scopeEmptyHint'))}</div>` : ''}
        <div class="scope-keys-list">
          ${m.scopeKeys.map((sk, idx) => {
            const extraScopes = sk.selectedScopes.filter((p) => !candPathSet.has(p));
            const meta = sk.scopeMeta || {};
            return `
            <div class="scope-key-card" data-sk-idx="${idx}">
              <div class="field-row">
                <div class="fluent-input" style="flex:0 0 156px">
                  <input type="text" data-sk-label="${idx}" value="${esc(sk.label)}" placeholder="${esc(t('pack.scopeRolePh'))}" />
                </div>
                <div class="fluent-input" style="flex:1">
                  <input type="password" data-sk-pw="${idx}" value="${esc(sk.password)}" placeholder="${esc(t('pack.scopePwPh'))}" />
                </div>
                <button class="btn-ghost btn-sm danger" data-sk-rm="${idx}" ${m.scopeKeys.length <= 1 ? 'disabled' : ''}>${esc(t('common.delete'))}</button>
              </div>
              ${m.scopeCandidates.length > 0 ? `
                <div>
                  <div class="scope-chips-label" style="margin-bottom:4px">${esc(t('pack.scopeQuickLabel'))}</div>
                  <div class="scope-chips">
                    ${m.scopeCandidates.map((cand) => {
                      const sel = sk.selectedScopes.includes(cand.path);
                      return `<button type="button" class="scope-chip ${sel ? 'selected' : ''}" data-sk-chip="${idx}" data-chip-path="${esc(cand.path)}" title="${esc(cand.path)}">${fileIcon(cand.is_dir ? 'folder' : 'text', 13)}<span>${esc(cand.path)}</span></button>`;
                    }).join('')}
                  </div>
                </div>
              ` : ''}
              <div class="field-row" style="flex-wrap:wrap">
                <button type="button" class="btn-std btn-sm" data-sk-pick-dir="${idx}" ${m.inputs.length === 0 ? 'disabled' : ''} title="${esc(t('pack.scopePickDirTip'))}">${IC.open(13)}<span>${esc(t('pack.scopePickDir'))}</span></button>
                <button type="button" class="btn-std btn-sm" data-sk-pick-file="${idx}" ${m.inputs.length === 0 ? 'disabled' : ''} title="${esc(t('pack.scopePickFileTip'))}">${IC.append(13)}<span>${esc(t('pack.scopePickFile'))}</span></button>
                ${sk.selectedScopes.length > 0 ? `<button type="button" class="btn-ghost btn-sm" data-sk-clear-scopes="${idx}" style="color:var(--text-muted)">${esc(t('pack.scopeClearSel', { count: sk.selectedScopes.length }))}</button>` : ''}
              </div>
              ${extraScopes.length > 0 ? `
                <div>
                  <div class="scope-chips-label" style="margin-bottom:4px">${esc(t('pack.scopeExtraLabel'))}</div>
                  <div class="scope-chips">
                    ${extraScopes.map((p) => `<button type="button" class="scope-chip selected mono" data-sk-rm-scope="${idx}" data-rm-path="${esc(p)}" title="${esc(t('pack.scopeRmTip', { path: p }))}">${fileIcon(meta[p] === false ? 'text' : 'folder', 13)}<span>${esc(p)} ✕</span></button>`).join('')}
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
          <div class="modal-title">${esc(t('pack.title'))}</div>
          <button class="btn-ghost btn-icon" id="m-close">✕</button>
        </div>
        <div class="modal-body">
          <div>
            <div class="summary-row" style="margin-bottom:6px">
              <span class="field-label" style="margin:0">${esc(t('pack.inputsLabel'))}</span>
              <div class="field-row">
                <button class="btn-std btn-sm" id="pk-add-files">${esc(t('pack.addFiles'))}</button>
                <button class="btn-std btn-sm" id="pk-add-folder">${esc(t('pack.addFolder'))}</button>
                <button class="btn-ghost btn-sm" id="pk-clear" ${m.inputs.length === 0 ? 'disabled' : ''}>${esc(t('common.clear'))}</button>
              </div>
            </div>
            <div class="input-list">
              ${m.inputs.length === 0
                ? `<div style="padding:14px;text-align:center;color:var(--text-muted);font-size:12px">${esc(t('pack.inputsEmpty'))}</div>`
                : m.inputs.map((p, i) => `
                  <div class="input-list-item">
                    <span class="mono" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(p)}">${esc(p)}</span>
                    <button class="btn-ghost btn-sm" data-pk-rm="${i}" style="height:22px">${esc(t('common.remove'))}</button>
                  </div>
                `).join('')
              }
            </div>
          </div>

          <div>
            <label class="field-label">${esc(t('pack.outputLabel'))}</label>
            <div class="field-row">
              <div class="fluent-input" style="flex:1">
                <input type="text" id="pk-out" value="${esc(m.outputPath)}" placeholder="${esc(t('pack.outputPlaceholder'))}" />
              </div>
              <button class="btn-std" id="pk-browse">${esc(t('common.browse'))}</button>
            </div>
          </div>

          <div>
            <label class="field-label">${esc(t('pack.tierLabel'))}</label>
            <div class="tier-grid">
              <button class="tier-card ${m.tier === 'fast' ? 'selected' : ''}" data-pk-tier="fast">
                <div class="tier-card-title">${esc(t('pack.tierFastTitle'))}</div>
                <div class="tier-card-sub">${esc(t('pack.tierFastSub'))}</div>
              </button>
              <button class="tier-card ${m.tier === 'balanced' ? 'selected' : ''}" data-pk-tier="balanced">
                <div class="tier-card-title">${esc(t('pack.tierBalTitle'))}</div>
                <div class="tier-card-sub">${esc(t('pack.tierBalSub'))}</div>
              </button>
              <button class="tier-card ${m.tier === 'extreme' ? 'selected' : ''}" data-pk-tier="extreme">
                <div class="tier-card-title">${esc(t('pack.tierExtTitle'))}</div>
                <div class="tier-card-sub">${esc(t('pack.tierExtSub'))}</div>
              </button>
            </div>
          </div>

          <div>
            <label class="field-label">${esc(t('pack.splitLabel'))}</label>
            <div class="field-row">
              <select class="select-std" id="pk-split-preset" style="height:32px;flex:1">
                <option value="" ${m.splitPreset === '' ? 'selected' : ''}>${esc(t('pack.splitNone'))}</option>
                <option value="50M" ${m.splitPreset === '50M' ? 'selected' : ''}>${esc(t('pack.split50M'))}</option>
                <option value="190M" ${m.splitPreset === '190M' ? 'selected' : ''}>${esc(t('pack.split190M'))}</option>
                <option value="1900M" ${m.splitPreset === '1900M' ? 'selected' : ''}>${esc(t('pack.split1900M'))}</option>
                <option value="3900M" ${m.splitPreset === '3900M' ? 'selected' : ''}>${esc(t('pack.split3900M'))}</option>
                <option value="custom" ${m.splitPreset === 'custom' ? 'selected' : ''}>${esc(t('pack.splitCustom'))}</option>
              </select>
              ${m.splitPreset === 'custom' ? `<div class="fluent-input" style="flex:1"><input type="text" id="pk-split-custom" value="${esc(m.splitCustom)}" placeholder="${esc(t('pack.splitCustomPh'))}" /></div>` : ''}
            </div>
          </div>

          <div class="field-box">
            <label class="check-line">
              <input type="checkbox" id="pk-enc" ${m.enableEncrypt ? 'checked' : ''} />
              <strong>${esc(t('pack.enableEncrypt'))}</strong>
            </label>
            ${m.enableEncrypt ? `
              <div class="field-row" style="gap:14px;flex-wrap:wrap">
                <label class="check-line"><input type="radio" name="encmode" id="pk-stealth" ${m.encMode === 'stealth' ? 'checked' : ''} />${esc(t('pack.modeStealth'))}</label>
                <label class="check-line"><input type="radio" name="encmode" id="pk-content" ${m.encMode === 'content' ? 'checked' : ''} />${esc(t('pack.modeContent'))}</label>
                <label class="check-line"><input type="radio" name="encmode" id="pk-multi" ${m.encMode === 'multi' ? 'checked' : ''} />${esc(t('pack.modeMulti'))}</label>
              </div>
              <div class="field-row">
                <div class="fluent-input" style="flex:1"><input type="password" id="pk-pw" value="${esc(m.password)}" placeholder="${esc(pwPlaceholder)}" /></div>
                <div class="fluent-input" style="flex:1"><input type="password" id="pk-pw2" value="${esc(m.passwordConfirm)}" placeholder="${esc(pw2Placeholder)}" /></div>
              </div>
              ${scopeKeysHtml}
              <label class="check-line">
                <input type="checkbox" id="pk-kdf-high" ${m.kdfHigh ? 'checked' : ''} />
                <span>${esc(t('pack.kdfHigh'))}</span>
              </label>
            ` : ''}
            <label class="check-line">
              <input type="checkbox" id="pk-idx" ${m.buildIndex ? 'checked' : ''} />
              <span>${esc(t('pack.buildIndex'))}</span>
            </label>
          </div>

          ${m.errorMsg ? `<div class="alert-err">${esc(m.errorMsg)}</div>` : ''}
          ${m.lastCreated ? `
            <div class="alert-ok">
              <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(t('pack.doneBanner', { path: m.lastCreated }))}</span>
              <button class="btn-primary btn-sm" id="pk-open-created">${esc(t('pack.openCreated'))}</button>
            </div>
          ` : ''}
        </div>
        <div class="modal-footer">
          <button class="btn-std" id="m-cancel">${esc(t('common.close'))}</button>
          <button class="btn-primary" id="pk-submit">${IC.newPack(14)}<span>${esc(t('pack.submit'))}</span></button>
        </div>
      </div>
    `;

    const close = () => { state.modal = null; renderModal(); };
    backdrop.querySelector('#m-remote-docs')?.addEventListener('click', () => openDocs('guide/remote#auth'));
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
        m.scopeKeys.push({ label: t('pack.defaultRoleExternal'), password: '', selectedScopes: [], scopeMeta: {} });
      }
      if (m.inputs.length > 0 && m.scopeCandidates.length === 0) {
        await refreshPackScopeCandidates(m);
      }
      renderModal();
    });
    backdrop.querySelector('#pk-add-key')?.addEventListener('click', () => {
      if (m.scopeKeys.length >= 63) {
        m.errorMsg = t('pack.errMaxKeys');
        renderModal();
        return;
      }
      m.scopeKeys.push({
        label: t('pack.defaultRoleDept', { num: m.scopeKeys.length + 1 }),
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
          m.errorMsg = t('pack.errIgnoredOutside', { count: res.ignored_outside });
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
      if (m.inputs.length === 0) { m.errorMsg = t('pack.errNoInputs'); renderModal(); return; }
      if (!m.outputPath.trim()) { m.errorMsg = t('pack.errNoOutput'); renderModal(); return; }
      let builtScopeKeys = [];
      if (m.enableEncrypt) {
        if (!m.password) {
          m.errorMsg = m.encMode === 'multi' ? t('pack.errNoMasterPw') : t('pack.errNoPw');
          renderModal();
          return;
        }
        if (m.password !== m.passwordConfirm) { m.errorMsg = t('pack.errPwMismatch'); renderModal(); return; }
        if (m.encMode === 'multi') {
          if (m.scopeKeys.length === 0) { m.errorMsg = t('pack.errNoScopeKeys'); renderModal(); return; }
          const seenPw = new Set([m.password]);
          for (let i = 0; i < m.scopeKeys.length; i++) {
            const sk = m.scopeKeys[i];
            const name = sk.label.trim() || t('pack.defaultRoleDept', { num: i + 1 });
            if (!sk.password) { m.errorMsg = t('pack.errKeyNoPw', { name }); renderModal(); return; }
            if (seenPw.has(sk.password)) { m.errorMsg = t('pack.errKeyDupPw', { name }); renderModal(); return; }
            seenPw.add(sk.password);
            const scopes = Array.from(new Set(sk.selectedScopes));
            if (scopes.length === 0) {
              m.errorMsg = t('pack.errKeyNoScopes', { name });
              renderModal();
              return;
            }
            builtScopeKeys.push({ label: name, password: sk.password, scopes });
          }
        }
      }
      const splitSize = m.splitPreset === 'custom' ? m.splitCustom.trim() : m.splitPreset;
      if (m.splitPreset === 'custom' && !splitSize) {
        m.errorMsg = t('pack.errCustomSplit');
        renderModal();
        return;
      }
      m.errorMsg = null;
      m.lastCreated = null;
      state.busy = true;
      showProgressModal(m.enableEncrypt && m.encMode === 'multi' ? t('prog.packMulti') : t('prog.pack'));
      let shouldAutoClose = false;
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
          t('status.packDone', {
            path: stats.output_path,
            raw: formatBytes(stats.raw_bytes),
            arc: formatBytes(stats.archive_bytes),
            ratio,
            dedup: stats.deduplicated_refs,
            ms: stats.elapsed_ms,
          }),
          'success'
        );
        if (m.autoCloseOnSuccess) {
          shouldAutoClose = true;
          state.modal = null;
          await closeAppAfterQuickAction();
        }
      } catch (e) {
        m.errorMsg = parseErr(e).message;
        setStatus(t('status.packFailed', { msg: m.errorMsg }), 'error');
      } finally {
        state.busy = false;
        if (!shouldAutoClose) {
          hideProgressModal();
          renderAll();
        }
      }
    });
  }

  function openDocs(section = '') {
    const loc = (i18n.currentLocale?.() || 'en').toLowerCase();
    const isZh = loc.startsWith('zh');
    const clean = String(section || '').replace(/^\/+/, '');
    const subpath = isZh ? clean : (clean ? `en/${clean}` : 'en/');
    invoke('open_docs_url', { subpath }).catch((e) => {
      setStatus(parseErr(e).message, 'error');
    });
  }

  function renderRemoteModal(backdrop, m) {
    backdrop.innerHTML = `
      <div class="modal-dialog">
        <div class="modal-header">
          <div class="modal-title">${esc(t('remote.title'))}</div>
          <div style="display:flex;align-items:center;gap:4px">
            <button class="btn-ghost btn-icon" id="m-remote-docs" title="${esc(t('remote.docsTip'))}">${IC.help(15)}</button>
            <button class="btn-ghost btn-icon" id="m-close">✕</button>
          </div>
        </div>
        <div class="modal-body">
          <div>
            <label class="field-label">${esc(t('remote.urlLabel'))}</label>
            <div class="fluent-input">
              <input type="text" id="rm-url" value="${esc(m.url)}" placeholder="${esc(t('remote.urlPh'))}" />
            </div>
          </div>

          <div class="field-box">
            <label class="field-label" style="margin:0">${esc(t('remote.authLabel'))}</label>
            <div class="field-row" style="gap:14px;flex-wrap:wrap">
              <label class="check-line"><input type="radio" name="rmauth" id="rm-auth-none" ${m.authMode === 'none' ? 'checked' : ''} />${esc(t('remote.authNone'))}</label>
              <label class="check-line"><input type="radio" name="rmauth" id="rm-auth-basic" ${m.authMode === 'basic' ? 'checked' : ''} />${esc(t('remote.authBasic'))}</label>
              <label class="check-line"><input type="radio" name="rmauth" id="rm-auth-bearer" ${m.authMode === 'bearer' ? 'checked' : ''} />${esc(t('remote.authBearer'))}</label>
            </div>
            ${m.authMode === 'basic' ? `
              <div class="field-row">
                <div class="fluent-input" style="flex:1"><input type="text" id="rm-user" value="${esc(m.httpUser)}" placeholder="${esc(t('remote.userPh'))}" /></div>
                <div class="fluent-input" style="flex:1"><input type="password" id="rm-pass" value="${esc(m.httpPass)}" placeholder="${esc(t('remote.passPh'))}" /></div>
              </div>
            ` : ''}
            ${m.authMode === 'bearer' ? `
              <div class="fluent-input"><input type="password" id="rm-token" value="${esc(m.httpToken)}" placeholder="${esc(t('remote.tokenPh'))}" /></div>
            ` : ''}
          </div>

          <div class="field-row">
            <div style="flex:1">
              <label class="field-label">${esc(t('remote.arcPwLabel'))}</label>
              <div class="fluent-input"><input type="password" id="rm-arc-pw" value="${esc(m.password)}" placeholder="${esc(t('remote.arcPwPh'))}" /></div>
            </div>
            <div style="flex:1">
              <label class="field-label">${esc(t('remote.proxyLabel'))}</label>
              <div class="fluent-input"><input type="text" id="rm-proxy" value="${esc(m.proxy)}" placeholder="${esc(t('remote.proxyPh'))}" /></div>
            </div>
          </div>

          <div class="scope-hint">${esc(t('remote.tip'))}</div>

          ${m.errorMsg ? `<div class="alert-err">${esc(m.errorMsg)}</div>` : ''}
        </div>
        <div class="modal-footer">
          <button class="btn-std" id="m-cancel">${esc(t('common.cancel'))}</button>
          <button class="btn-primary" id="rm-submit">${IC.globe(14)}<span>${esc(t('remote.submit'))}</span></button>
        </div>
      </div>
    `;

    const close = () => { state.modal = null; renderModal(); };
    const submit = () => {
      if (!m.url.trim()) { m.errorMsg = t('remote.errNoUrl'); renderModal(); return; }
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
    backdrop.querySelector('#m-remote-docs')?.addEventListener('click', () => openDocs('guide/remote#auth'));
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
          <div class="modal-title">${esc(m.title || t('pw.titleDefault'))}</div>
          <button class="btn-ghost btn-icon" id="m-close">✕</button>
        </div>
        <div class="modal-body">
          <div style="font-size:12.5px;color:var(--text-secondary)">
            ${esc(t('pw.targetArchive'))} <span class="mono" style="color:var(--text-primary)">${esc(name)}</span>
          </div>
          ${m.hint ? `<div class="scope-hint">${esc(m.hint)}</div>` : ''}
          <div class="fluent-input">
            <input type="${m.showPassword ? 'text' : 'password'}" id="pw-input" value="${esc(m.password)}" placeholder="${esc(t('pw.placeholder'))}" />
            <button class="btn-ghost btn-sm" id="pw-toggle" style="height:24px">${esc(m.showPassword ? t('common.hide') : t('common.show'))}</button>
          </div>
          ${m.errorMsg ? `<div class="alert-err">${esc(m.errorMsg)}</div>` : ''}
        </div>
        <div class="modal-footer">
          <button class="btn-std" id="m-cancel">${esc(t('common.cancel'))}</button>
          <button class="btn-primary" id="pw-submit">${esc(t('pw.submit'))}</button>
        </div>
      </div>
    `;
    const close = () => {
      if ((m.mode === 'quick_extract' || m.mode === 'convert_to' || m.mode === 'quick_convert') && m.autoClose && !state.archive) {
        invoke('close_app_window').catch(() => {});
        return;
      }
      state.modal = null;
      renderModal();
    };
    const submit = () => {
      if (!m.password) { m.errorMsg = t('pw.errEmpty'); renderModal(); return; }
      const pw = m.password;
      if (m.mode === 'quick_extract') {
        doQuickExtract(m.targetPath, m.toSubfolder, pw, !!m.autoClose, m.destDir, !!m.overwrite);
      } else if (m.mode === 'convert_to') {
        doConvertArchiveTo(m.targetPath, m.outputPath, m.targetFormat, pw, !!m.overwrite, !!m.autoClose, m.preservePassword !== false);
      } else if (m.mode === 'quick_convert') {
        doConvertLegacy(m.targetFormat || 'balanced', m.targetPath || null, !!m.autoClose, pw);
      } else if (m.mode === 'open_remote') {
        doOpenRemote({ url: m.targetPath, password: pw, reuseSessionAuth: true });
      } else {
        doOpenArchive(m.targetPath, pw);
      }
    };
    backdrop.querySelector('#m-remote-docs')?.addEventListener('click', () => openDocs('guide/remote#auth'));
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

  function joinWinPath(dir, name) {
    const d = (dir || '').trim().replace(/[\\/]+$/, '');
    const sep = (d.includes('/') || state.platform !== 'windows') && !d.includes('\\') ? '/' : '\\';
    if (!d) return name || '';
    if (!name) return d;
    return `${d}${sep}${name}`;
  }

  function packFormatExt(fmt) {
    if (fmt === 'fast') return '.mzf';
    if (fmt === 'balanced') return '.mzb';
    if (fmt === 'extreme') return '.mzx';
    if (fmt === 'zip') return '.zip';
    if (fmt === '7z') return '.7z';
    if (fmt === 'targz') return '.tar.gz';
    return '.mzb';
  }

  function buildPackToOutputPath(destDir, rawName, fmt) {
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

  function renderExtractToModal(backdrop, m) {
    const arcName = m.archive.split(/[\\/]/).pop() || m.archive;
    const previewPath = m.toSubfolder
      ? joinWinPath(m.destDir, m.folderName)
      : (m.destDir || '').trim();

    backdrop.innerHTML = `
      <div class="modal-dialog">
        <div class="modal-header">
          <div class="modal-title">${esc(t('extractTo.title'))}</div>
          <button class="btn-ghost btn-icon" id="m-close">✕</button>
        </div>
        <div class="modal-body" style="gap:12px">
          <div style="font-size:12.5px;color:var(--text-secondary)">
            ${esc(t('pw.targetArchive'))} <span class="mono" style="color:var(--text-primary)" title="${esc(m.archive)}">${esc(arcName)}</span>
          </div>
          <div>
            <label class="field-label">${esc(t('extractTo.destLabel'))}</label>
            <div class="field-row">
              <div class="fluent-input" style="flex:1">
                <input type="text" id="et-dest" value="${esc(m.destDir)}" placeholder="${esc(t('extractTo.destPh'))}" />
              </div>
              <button class="btn-std" id="et-browse">${esc(t('common.browse'))}</button>
            </div>
          </div>
          <div class="field-box" style="gap:8px">
            <label class="check-line">
              <input type="radio" name="et-mode" id="et-mode-sub" ${m.toSubfolder ? 'checked' : ''} />
              <span>${esc(t('extractTo.modeSubfolder', { folder: m.folderName }))}</span>
            </label>
            <label class="check-line">
              <input type="radio" name="et-mode" id="et-mode-cur" ${!m.toSubfolder ? 'checked' : ''} />
              <span>${esc(t('extractTo.modeCurrent'))}</span>
            </label>
            <label class="check-line" style="margin-top:2px;color:var(--text-secondary)">
              <input type="checkbox" id="et-overwrite" ${m.overwrite ? 'checked' : ''} />
              <span>${esc(t('extractTo.overwrite'))}</span>
            </label>
          </div>
          <div>
            <div class="field-label" style="margin-bottom:4px">${esc(t('extractTo.previewLabel'))}</div>
            <div class="path-preview-box mono" id="et-preview" title="${esc(previewPath)}">${esc(previewPath || '—')}</div>
          </div>
          ${m.errorMsg ? `<div class="alert-err">${esc(m.errorMsg)}</div>` : ''}
        </div>
        <div class="modal-footer">
          <button class="btn-std" id="m-cancel">${esc(t('common.cancel'))}</button>
          <button class="btn-primary" id="et-submit">${IC.extract(14)}<span>${esc(t('extractTo.submit'))}</span></button>
        </div>
      </div>
    `;

    const close = () => {
      if (state.compactMode && !state.archive) {
        invoke('close_app_window').catch(() => {});
        return;
      }
      state.modal = null;
      renderModal();
    };
    const updatePreview = () => {
      const p = m.toSubfolder ? joinWinPath(m.destDir, m.folderName) : (m.destDir || '').trim();
      const box = backdrop.querySelector('#et-preview');
      if (box) {
        box.textContent = p || '—';
        box.title = p || '';
      }
    };
    const submit = () => {
      const dest = (m.destDir || '').trim();
      if (!dest) {
        m.errorMsg = t('extractTo.errNoDest');
        renderModal();
        return;
      }
      m.errorMsg = null;
      doQuickExtract(m.archive, !!m.toSubfolder, null, true, dest, !!m.overwrite);
    };

    backdrop.querySelector('#m-close')?.addEventListener('click', close);
    backdrop.querySelector('#m-cancel')?.addEventListener('click', close);
    backdrop.querySelector('#et-dest')?.addEventListener('input', (ev) => {
      m.destDir = ev.target.value;
      updatePreview();
    });
    backdrop.querySelector('#et-dest')?.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') submit();
    });
    backdrop.querySelector('#et-browse')?.addEventListener('click', async () => {
      const dir = await invoke('pick_folder_in', {
        initialDir: m.destDir || null,
        purpose: 'extract',
      });
      if (dir) {
        m.destDir = dir;
        renderModal();
      }
    });
    backdrop.querySelector('#et-mode-sub')?.addEventListener('change', () => {
      m.toSubfolder = true;
      updatePreview();
    });
    backdrop.querySelector('#et-mode-cur')?.addEventListener('change', () => {
      m.toSubfolder = false;
      updatePreview();
    });
    backdrop.querySelector('#et-overwrite')?.addEventListener('change', (ev) => {
      m.overwrite = ev.target.checked;
    });
    backdrop.querySelector('#et-submit')?.addEventListener('click', submit);
  }

  function renderPackToModal(backdrop, m) {
    const firstName = m.paths.length > 0 ? (m.paths[0].split(/[\\/]/).pop() || m.paths[0]) : '';
    const srcSummary = m.paths.length > 1
      ? t('packTo.sourceMulti', { name: firstName, count: m.paths.length })
      : firstName;
    const ext = packFormatExt(m.format);
    const outPreview = buildPackToOutputPath(m.destDir, m.fileName, m.format);
    const formats = [
      { id: 'balanced', label: t('packTo.fmtBalanced'), ext: '.mzb' },
      { id: 'fast', label: t('packTo.fmtFast'), ext: '.mzf' },
      { id: 'extreme', label: t('packTo.fmtExtreme'), ext: '.mzx' },
      { id: 'zip', label: 'ZIP', ext: '.zip' },
      { id: '7z', label: '7-Zip', ext: '.7z' },
      { id: 'targz', label: 'TAR.GZ', ext: '.tar.gz' },
    ];

    backdrop.innerHTML = `
      <div class="modal-dialog">
        <div class="modal-header">
          <div class="modal-title">${esc(t('packTo.title'))}</div>
          <button class="btn-ghost btn-icon" id="m-close">✕</button>
        </div>
        <div class="modal-body" style="gap:11px">
          <div style="font-size:12.5px;color:var(--text-secondary)">
            ${esc(t('packTo.sourceLabel'))} <span class="mono" style="color:var(--text-primary)" title="${esc(m.paths.join('\n'))}">${esc(srcSummary)}</span>
          </div>
          <div>
            <label class="field-label">${esc(t('packTo.destLabel'))}</label>
            <div class="field-row">
              <div class="fluent-input" style="flex:1">
                <input type="text" id="pt-dest" value="${esc(m.destDir)}" placeholder="${esc(t('packTo.destPh'))}" />
              </div>
              <button class="btn-std" id="pt-browse">${esc(t('common.browse'))}</button>
            </div>
          </div>
          <div>
            <label class="field-label">${esc(t('packTo.nameLabel'))}</label>
            <div class="field-row">
              <div class="fluent-input" style="flex:1">
                <input type="text" id="pt-name" value="${esc(m.fileName)}" placeholder="${esc(t('packTo.namePh'))}" />
                <span class="ext-badge mono">${esc(ext)}</span>
              </div>
            </div>
          </div>
          <div>
            <label class="field-label">${esc(t('packTo.formatLabel'))}</label>
            <div class="fmt-pill-grid">
              ${formats.map((f) => `
                <button type="button" class="fmt-pill ${m.format === f.id ? 'selected' : ''}" data-pt-fmt="${f.id}">
                  <span>${esc(f.label)}</span>
                  <span class="fmt-ext mono">${esc(f.ext)}</span>
                </button>
              `).join('')}
            </div>
          </div>
          <div>
            <div class="field-label" style="margin-bottom:4px">${esc(t('packTo.previewLabel'))}</div>
            <div class="path-preview-box mono" id="pt-preview" title="${esc(outPreview)}">${esc(outPreview || '—')}</div>
          </div>
          ${m.errorMsg ? `<div class="alert-err">${esc(m.errorMsg)}</div>` : ''}
        </div>
        <div class="modal-footer split-footer">
          <button type="button" class="footer-link-btn" id="pt-advanced">${esc(t('packTo.advancedBtn'))}</button>
          <div class="field-row">
            <button class="btn-std" id="m-cancel">${esc(t('common.cancel'))}</button>
            <button class="btn-primary" id="pt-submit">${IC.newPack(14)}<span>${esc(t('pack.submit'))}</span></button>
          </div>
        </div>
      </div>
    `;

    const close = () => {
      if (state.compactMode && !state.archive) {
        invoke('close_app_window').catch(() => {});
        return;
      }
      state.modal = null;
      renderModal();
    };
    const updatePreview = () => {
      const p = buildPackToOutputPath(m.destDir, m.fileName, m.format);
      const box = backdrop.querySelector('#pt-preview');
      if (box) {
        box.textContent = p || '—';
        box.title = p || '';
      }
    };
    const submit = async () => {
      const dir = (m.destDir || '').trim();
      const rawName = (m.fileName || '').trim();
      if (!dir) { m.errorMsg = t('packTo.errNoDest'); renderModal(); return; }
      if (!rawName) { m.errorMsg = t('packTo.errNoName'); renderModal(); return; }
      if (/[\\/:*?"<>|]/.test(rawName)) { m.errorMsg = t('packTo.errBadName'); renderModal(); return; }
      const outPath = buildPackToOutputPath(dir, rawName, m.format);
      const isMizarFmt = m.format === 'fast' || m.format === 'balanced' || m.format === 'extreme';
      m.errorMsg = null;
      state.modal = null;
      state.busy = true;
      showProgressModal(
        isMizarFmt
          ? t('prog.quickPack', { tier: m.format })
          : t('prog.quickPackLegacy', { format: m.format.toUpperCase() })
      );
      let shouldAutoClose = false;
      try {
        if (isMizarFmt) {
          await invoke('pack_archive', {
            req: {
              inputs: m.paths,
              output_path: outPath,
              tier: m.format,
              enable_encrypt: false,
              stealth_mode: true,
              multi_scope: false,
              password: '',
              scope_keys: [],
              kdf_high: false,
              build_index: true,
              split_size: null,
            },
          });
        } else {
          await invoke('pack_legacy_custom', {
            inputs: m.paths,
            outputPath: outPath,
            format: m.format,
          });
        }
        shouldAutoClose = true;
        await closeAppAfterQuickAction();
      } catch (e) {
        const err = parseErr(e);
        setStatus(t('status.packFailed', { msg: err.message }), 'error');
        openSecurityAlertModal(err, {
          targetPath: outPath,
          autoCloseOnDismiss: !state.archive,
        });
      } finally {
        state.busy = false;
        if (!shouldAutoClose) {
          hideProgressModal();
          renderAll();
        }
      }
    };

    backdrop.querySelector('#m-close')?.addEventListener('click', close);
    backdrop.querySelector('#m-cancel')?.addEventListener('click', close);
    backdrop.querySelector('#pt-dest')?.addEventListener('input', (ev) => {
      m.destDir = ev.target.value;
      updatePreview();
    });
    backdrop.querySelector('#pt-name')?.addEventListener('input', (ev) => {
      m.fileName = ev.target.value;
      updatePreview();
    });
    backdrop.querySelector('#pt-dest')?.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') submit(); });
    backdrop.querySelector('#pt-name')?.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') submit(); });
    backdrop.querySelector('#pt-browse')?.addEventListener('click', async () => {
      const dir = await invoke('pick_folder_in', {
        initialDir: m.destDir || null,
        purpose: 'pack',
      });
      if (dir) {
        m.destDir = dir;
        renderModal();
      }
    });
    backdrop.querySelectorAll('[data-pt-fmt]').forEach((btn) => {
      btn.addEventListener('click', () => {
        m.format = btn.dataset.ptFmt;
        renderModal();
      });
    });
    backdrop.querySelector('#pt-advanced')?.addEventListener('click', async () => {
      const tier = (m.format === 'fast' || m.format === 'balanced' || m.format === 'extreme') ? m.format : 'balanced';
      const outPath = buildPackToOutputPath(m.destDir, m.fileName, tier);
      if (state.compactMode) {
        applyCompactMode(false);
      }
      await openPackModal(m.paths, { autoCloseOnSuccess: true });
      if (state.modal && state.modal.type === 'pack') {
        state.modal.tier = tier;
        if (outPath) state.modal.outputPath = outPath;
        renderAll();
      }
    });
    backdrop.querySelector('#pt-submit')?.addEventListener('click', submit);
  }

  function renderConvertToModal(backdrop, m) {
    const arcName = m.archive.split(/[\\/]/).pop() || m.archive;
    const ext = packFormatExt(m.format);
    const outPreview = buildPackToOutputPath(m.destDir, m.fileName, m.format);
    const formats = [
      { id: 'balanced', label: t('packTo.fmtBalanced'), ext: '.mzb' },
      { id: 'fast', label: t('packTo.fmtFast'), ext: '.mzf' },
      { id: 'extreme', label: t('packTo.fmtExtreme'), ext: '.mzx' },
      { id: 'zip', label: 'ZIP', ext: '.zip' },
      { id: '7z', label: '7-Zip', ext: '.7z' },
      { id: 'targz', label: 'TAR.GZ', ext: '.tar.gz' },
    ];

    backdrop.innerHTML = `
      <div class="modal-dialog">
        <div class="modal-header">
          <div class="modal-title">${esc(t('convertTo.title'))}</div>
          <button class="btn-ghost btn-icon" id="m-close">✕</button>
        </div>
        <div class="modal-body" style="gap:11px">
          <div style="font-size:12.5px;color:var(--text-secondary)">
            ${esc(t('convertTo.sourceLabel'))} <span class="mono" style="color:var(--text-primary)" title="${esc(m.archive)}">${esc(arcName)}</span>
          </div>
          <div>
            <label class="field-label">${esc(t('convertTo.formatLabel'))}</label>
            <div class="fmt-pill-grid">
              ${formats.map((f) => {
                const isCur = m.sourceFormat && m.sourceFormat === f.id;
                const labelTxt = isCur ? `${f.label} · ${t('convertTo.currentTag')}` : f.label;
                return `
                  <button type="button" class="fmt-pill ${m.format === f.id ? 'selected' : ''}" data-ct-fmt="${f.id}">
                    <span>${esc(labelTxt)}</span>
                    <span class="fmt-ext mono">${esc(f.ext)}</span>
                  </button>
                `;
              }).join('')}
            </div>
          </div>
          <div>
            <label class="field-label">${esc(t('convertTo.destLabel'))}</label>
            <div class="field-row">
              <div class="fluent-input" style="flex:1">
                <input type="text" id="ct-dest" value="${esc(m.destDir)}" placeholder="${esc(t('convertTo.destPh'))}" />
              </div>
              <button class="btn-std" id="ct-browse">${esc(t('common.browse'))}</button>
            </div>
          </div>
          <div>
            <label class="field-label">${esc(t('convertTo.nameLabel'))}</label>
            <div class="field-row">
              <div class="fluent-input" style="flex:1">
                <input type="text" id="ct-name" value="${esc(m.fileName)}" placeholder="${esc(t('convertTo.namePh'))}" />
                <span class="ext-badge mono">${esc(ext)}</span>
              </div>
            </div>
          </div>
          <div style="display:flex;flex-direction:column;gap:7px">
            <label class="check-line" style="color:var(--text-secondary)">
              <input type="checkbox" id="ct-overwrite" ${m.overwrite ? 'checked' : ''} />
              <span>${esc(t('convertTo.overwrite'))}</span>
            </label>
            ${m.sourceEncrypted ? `
              <label class="check-line" style="color:var(--text-primary)">
                <input type="checkbox" id="ct-keep-pw" ${m.preservePassword ? 'checked' : ''} />
                <span>${esc(t('convertTo.preservePw'))}</span>
              </label>
            ` : ''}
          </div>
          ${m.sourceEncrypted && m.preservePassword && m.format === 'targz'
            ? `<div class="alert-err">${esc(t('convertTo.targzNoPwHint'))}</div>`
            : ''}
          <div>
            <div class="field-label" style="margin-bottom:4px">${esc(t('convertTo.previewLabel'))}</div>
            <div class="path-preview-box mono" id="ct-preview" title="${esc(outPreview)}">${esc(outPreview || '—')}</div>
          </div>
          ${m.errorMsg ? `<div class="alert-err">${esc(m.errorMsg)}</div>` : ''}
        </div>
        <div class="modal-footer">
          <button class="btn-std" id="m-cancel">${esc(t('common.cancel'))}</button>
          <button class="btn-primary" id="ct-submit">${IC.convert(14)}<span>${esc(t('convertTo.submit'))}</span></button>
        </div>
      </div>
    `;

    const close = () => {
      if (state.compactMode && !state.archive) {
        invoke('close_app_window').catch(() => {});
        return;
      }
      state.modal = null;
      renderModal();
    };
    const updatePreview = () => {
      const p = buildPackToOutputPath(m.destDir, m.fileName, m.format);
      const box = backdrop.querySelector('#ct-preview');
      if (box) {
        box.textContent = p || '—';
        box.title = p || '';
      }
    };
    const submit = () => {
      const dir = (m.destDir || '').trim();
      const rawName = (m.fileName || '').trim();
      if (!dir) { m.errorMsg = t('packTo.errNoDest'); renderModal(); return; }
      if (!rawName) { m.errorMsg = t('packTo.errNoName'); renderModal(); return; }
      if (/[\\/:*?"<>|]/.test(rawName)) { m.errorMsg = t('packTo.errBadName'); renderModal(); return; }
      const outPath = buildPackToOutputPath(dir, rawName, m.format);
      if (outPath.replace(/\//g, '\\').toLowerCase() === (m.archive || '').trim().replace(/\//g, '\\').toLowerCase()) {
        m.errorMsg = t('convertTo.sameFileErr');
        renderModal();
        return;
      }
      if (m.sourceEncrypted && m.preservePassword && m.format === 'targz') {
        m.errorMsg = t('convertTo.targzNoPwHint');
        renderModal();
        return;
      }
      m.errorMsg = null;
      doConvertArchiveTo(m.archive, outPath, m.format, null, !!m.overwrite, !!m.autoClose, !!m.preservePassword);
    };

    backdrop.querySelector('#m-close')?.addEventListener('click', close);
    backdrop.querySelector('#m-cancel')?.addEventListener('click', close);
    backdrop.querySelector('#ct-dest')?.addEventListener('input', (ev) => {
      m.destDir = ev.target.value;
      updatePreview();
    });
    backdrop.querySelector('#ct-name')?.addEventListener('input', (ev) => {
      m.fileName = ev.target.value;
      updatePreview();
    });
    backdrop.querySelector('#ct-dest')?.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') submit(); });
    backdrop.querySelector('#ct-name')?.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') submit(); });
    backdrop.querySelector('#ct-overwrite')?.addEventListener('change', (ev) => {
      m.overwrite = ev.target.checked;
    });
    backdrop.querySelector('#ct-keep-pw')?.addEventListener('change', (ev) => {
      m.preservePassword = ev.target.checked;
      m.errorMsg = null;
      renderModal();
    });
    backdrop.querySelector('#ct-browse')?.addEventListener('click', async () => {
      const dir = await invoke('pick_folder_in', {
        initialDir: m.destDir || null,
        purpose: 'convert',
      });
      if (dir) {
        m.destDir = dir;
        renderModal();
      }
    });
    backdrop.querySelectorAll('[data-ct-fmt]').forEach((btn) => {
      btn.addEventListener('click', () => {
        m.format = btn.dataset.ctFmt;
        renderModal();
      });
    });
    backdrop.querySelector('#ct-submit')?.addEventListener('click', submit);
  }

  function renderTextPreviewModal(backdrop, m) {
    const d = m.data;
    backdrop.innerHTML = `
      <div class="modal-dialog xl">
        <div class="modal-header">
          <div class="modal-title mono">${esc(d.path)}</div>
          <div class="field-row">
            <button class="btn-std btn-sm" id="tp-extract">${IC.extract(13)}<span>${esc(t('textPreview.extractSingle'))}</span></button>
            <button class="btn-ghost btn-icon" id="m-close">✕</button>
          </div>
        </div>
        <div class="modal-body" style="gap:8px">
          <div style="font-size:12px;color:var(--text-muted)">
            ${esc(t('textPreview.meta', { lines: d.lines.length, size: formatBytes(d.total_size), trunc: d.truncated ? t('textPreview.truncated') : '' }))}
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
    const zoomLabel = m.zoom <= 0 ? t('imgPreview.fit') : `${Math.round(m.zoom * 100)}%`;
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
              <button class="btn-std btn-sm" id="im-prev" ${!hasPrev ? 'disabled' : ''}>${esc(t('imgPreview.prev'))}</button>
              <button class="btn-std btn-sm" id="im-next" ${!hasNext ? 'disabled' : ''}>${esc(t('imgPreview.next'))}</button>
              ${idx >= 0 ? `<span class="mono" style="font-size:12px;color:var(--text-muted)">${idx + 1} / ${m.siblings.length}</span>` : ''}
            </div>
            <div class="field-row">
              <button class="btn-std btn-sm" id="im-zout">-</button>
              <button class="btn-std btn-sm mono" id="im-zfit">${esc(zoomLabel)}</button>
              <button class="btn-std btn-sm" id="im-zin">+</button>
              <span class="cmd-divider" style="height:16px"></span>
              <button class="btn-std btn-sm" id="im-native">${IC.ext(13)}<span>${esc(t('imgPreview.openNative'))}</span></button>
              <button class="btn-std btn-sm" id="im-extract">${IC.extract(13)}<span>${esc(t('common.extract'))}</span></button>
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
    const descText = isRemote
      ? t('history.descRemote', { count: maxV })
      : isSplit
        ? t('history.descSplit', { count: maxV })
        : isMulti
          ? t('history.descMulti')
          : t('history.descNormal', { count: maxV });
    const compactTip = isRemote
      ? t('history.compactTipRemote')
      : isSplit
        ? t('history.compactTipSplit')
        : isMulti
          ? t('history.compactTipMulti')
          : t('history.compactTipNormal');
    backdrop.innerHTML = `
      <div class="modal-dialog wide">
        <div class="modal-header">
          <div class="modal-title">${esc(t('history.title'))}</div>
          <button class="btn-ghost btn-icon" id="m-close">✕</button>
        </div>
        <div class="modal-body">
          <div class="summary-row">
            <span style="color:var(--text-secondary);font-size:12.5px">${esc(descText)}</span>
            <button class="btn-std btn-sm" id="hist-compact" ${noCompact ? 'disabled' : ''} title="${esc(compactTip)}">${esc(t('history.compactBtn'))}</button>
          </div>

          <div class="snap-list">
            ${m.snapshots.map((s) => {
              const cur = s.version === m.activeVersion;
              return `
                <div class="snap-row">
                  <div class="field-row">
                    <span class="mono" style="font-weight:600;color:${cur ? 'var(--success)' : 'var(--text-primary)'}">${cur ? '● ' : '  '}v${s.version}</span>
                    <span class="mono" style="color:var(--text-secondary)">${esc(t('history.snapRowMeta', { files: s.file_count, size: formatBytes(s.raw_bytes), chunks: s.chunk_count }))}</span>
                  </div>
                  ${cur
                    ? `<span style="font-size:12px;color:var(--success);font-weight:500">${esc(t('history.active'))}</span>`
                    : `<button class="btn-std btn-sm" data-switch-ver="${s.version}">${esc(t('history.switchTo'))}</button>`
                  }
                </div>
              `;
            }).join('')}
          </div>

          ${maxV >= 2 ? `
            <div class="field-row">
              <strong>${esc(t('history.diffLabel'))}</strong>
              <select class="select-std mono" id="diff-from">
                ${m.snapshots.map((s) => `<option value="${s.version}" ${s.version === m.diffFrom ? 'selected' : ''}>v${s.version}</option>`).join('')}
              </select>
              <span>→</span>
              <select class="select-std mono" id="diff-to">
                ${m.snapshots.map((s) => `<option value="${s.version}" ${s.version === m.diffTo ? 'selected' : ''}>v${s.version}</option>`).join('')}
              </select>
              <span style="color:var(--text-muted);font-size:12px">${esc(t('history.diffCount', { count: m.diffs.length }))}</span>
            </div>
            <div class="diff-list">
              ${m.diffs.length === 0
                ? `<div style="padding:18px;text-align:center;color:var(--text-muted);font-size:12.5px">${esc(t('history.diffIdentical'))}</div>`
                : m.diffs.map((d) => {
                  const tag = d.kind === 'added' ? t('history.diffAdded') : d.kind === 'modified' ? t('history.diffModified') : t('history.diffRemoved');
                  const sz = d.kind === 'modified'
                    ? `${formatBytes(d.old_size || 0)} → ${formatBytes(d.new_size || 0)}`
                    : formatBytes((d.kind === 'removed' ? d.old_size : d.new_size) || 0);
                  return `
                    <div class="diff-row">
                      <div class="field-row" style="min-width:0">
                        <span class="diff-tag ${d.kind}">${esc(tag)}</span>
                        <span class="mono" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(d.path)}</span>
                      </div>
                      <span class="mono" style="color:var(--text-muted);flex-shrink:0">${esc(sz)}</span>
                    </div>
                  `;
                }).join('')
              }
            </div>
          ` : `<div style="color:var(--text-muted);font-size:12.5px">${esc(t('history.singleHint'))}</div>`}

          ${m.errorMsg ? `<div class="alert-err">${esc(m.errorMsg)}</div>` : ''}
        </div>
        <div class="modal-footer">
          <button class="btn-std" id="m-cancel">${esc(t('common.close'))}</button>
        </div>
      </div>
    `;

    const close = () => { state.modal = null; renderModal(); };
    backdrop.querySelector('#m-remote-docs')?.addEventListener('click', () => openDocs('guide/remote#auth'));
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
              ? t('status.switchLatest', { ver })
              : t('status.switchHistory', { ver }),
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
      showProgressModal(t('prog.compact'));
      try {
        const res = await invoke('compact_archive');
        state.archive = res.archive;
        state.curDir = '';
        state.selected.clear();
        state.searchReport = null;
        setStatus(
          t('status.compactDone', {
            oldSize: formatBytes(res.old_archive_bytes),
            newSize: formatBytes(res.new_archive_bytes),
            reclaimed: formatBytes(res.bytes_reclaimed),
            kept: res.chunks_kept_raw,
            repacked: res.chunks_repacked,
            dropped: res.chunks_dropped,
            ms: res.elapsed_ms,
          }),
          'success'
        );
      } catch (e) {
        const err = parseErr(e);
        if (err.code === 'PASSWORD_REQUIRED') {
          openPasswordModal({ mode: 'open', targetPath: state.archive.path, errorMsg: t('pw.errCompact') });
        }
        setStatus(t('status.compactFailed', { msg: err.message }), 'error');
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
          <div class="modal-title">${esc(t('info.title'))}</div>
          <button class="btn-ghost btn-icon" id="m-close">✕</button>
        </div>
        <div class="modal-body">
          <div class="info-grid">
            <div class="info-k">${esc(t('info.fileName'))}</div><div class="info-v">${esc(info.name)}</div>
            <div class="info-k">${esc(info.is_remote ? t('info.remoteUrl') : t('info.fullPath'))}</div><div class="info-v mono">${esc(info.path)}</div>
            ${info.is_remote && info.remote_stats ? `<div class="info-k">${esc(t('info.remoteStats'))}</div><div class="info-v mono">${esc(t('info.remoteStatsVal', { downloaded: formatBytes(info.remote_stats.bytes_downloaded), total: formatBytes(info.remote_stats.total_size), pct: calcSavedPct(info.remote_stats), requests: info.remote_stats.requests, cacheHits: info.remote_stats.cache_hits }))}</div>` : ''}
            <div class="info-k">${esc(t('info.formatTier'))}</div><div class="info-v">${esc(formatTier(info))}</div>
            ${(info.volume_count || 1) > 1 ? `<div class="info-k">${esc(t('info.volumes'))}</div><div class="info-v mono">${esc(t('info.volumesVal', { count: info.volume_count }))}</div>` : ''}
            ${info.mounted_drive ? `<div class="info-k">${esc(t('info.mountedDrive'))}</div><div class="info-v mono" style="color:var(--success)">${esc(t('info.mountedDriveVal', { root: info.mounted_drive }))}</div>` : ''}
            <div class="info-k">${esc(t('info.encryption'))}</div><div class="info-v">${esc(formatEncryption(info))}</div>
            ${info.is_multi_scope && info.access_label ? `
              <div class="info-k">${esc(t('info.activeKey'))}</div><div class="info-v">${esc(info.access_label)} (${esc(info.access_is_master ? t('info.keyRoleMaster') : t('info.keyRoleScoped'))})</div>
              <div class="info-k">${esc(t('info.scopes'))}</div><div class="info-v mono">${esc((info.access_scopes || []).join(', ') || '*')}</div>
            ` : ''}
            <div class="info-k">${esc(t('info.searchIndex'))}</div><div class="info-v">${esc(info.has_index ? t('info.indexOn') : t('info.indexOff'))}</div>
            <div class="info-k">${esc(t('info.fileCount'))}</div><div class="info-v mono">${info.file_count}</div>
            ${info.kind === 'mizar' ? `<div class="info-k">${esc(t('info.chunkCount'))}</div><div class="info-v mono">${info.chunk_count}</div>` : ''}
            <div class="info-k">${esc(t('info.rawTotal'))}</div><div class="info-v mono">${esc(formatBytes(info.raw_total))}</div>
            <div class="info-k">${esc(t('info.arcSize'))}</div><div class="info-v mono">${esc(formatBytes(info.archive_size))} (${ratio}%)</div>
            ${info.kind === 'mizar' ? `<div class="info-k">${esc(t('info.snapshots'))}</div><div class="info-v mono">${esc(t('info.snapshotsVal', { active: info.active_version, total: info.total_snapshots }))}</div>` : ''}
          </div>
        </div>
        <div class="modal-footer">
          <button class="btn-primary" id="m-ok">${esc(t('common.ok'))}</button>
        </div>
      </div>
    `;
    const close = () => { state.modal = null; renderModal(); };
    backdrop.querySelector('#m-remote-docs')?.addEventListener('click', () => openDocs('guide/remote#auth'));
    backdrop.querySelector('#m-close')?.addEventListener('click', close);
    backdrop.querySelector('#m-ok')?.addEventListener('click', close);
  }

  function renderMultiSearchModal(backdrop, m) {
    const rep = m.report;
    backdrop.innerHTML = `
      <div class="modal-dialog xl">
        <div class="modal-header">
          <div class="modal-title">${esc(t('multiSearch.title'))}</div>
          <button class="btn-ghost btn-icon" id="m-close">✕</button>
        </div>
        <div class="modal-body" style="gap:10px">
          <div>
            <div class="summary-row" style="margin-bottom:6px">
              <span class="field-label" style="margin:0">${esc(t('multiSearch.scopeLabel'))}</span>
              <div class="field-row">
                <button class="btn-std btn-sm" id="ms-add-folder">${esc(t('multiSearch.addFolder'))}</button>
                <button class="btn-std btn-sm" id="ms-add-file">${esc(t('multiSearch.addArchive'))}</button>
                <button class="btn-ghost btn-sm" id="ms-clear-targets" ${m.targets.length === 0 ? 'disabled' : ''}>${esc(t('common.clear'))}</button>
              </div>
            </div>
            <div class="input-list" style="max-height:84px">
              ${m.targets.length === 0
                ? `<div style="padding:10px;text-align:center;color:var(--text-muted);font-size:12px">${esc(t('multiSearch.emptyTargets'))}</div>`
                : m.targets.map((tg, i) => `
                  <div class="input-list-item">
                    <span class="mono" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(tg)}">${esc(tg)}</span>
                    <button class="btn-ghost btn-sm" data-ms-rm="${i}" style="height:22px">${esc(t('common.remove'))}</button>
                  </div>
                `).join('')
              }
            </div>
          </div>

          <div class="field-row" style="flex-wrap:wrap">
            <div class="fluent-input" style="flex:1;min-width:220px">
              <span style="color:var(--text-muted);display:inline-flex">${IC.search(14)}</span>
              <input type="text" id="ms-query" value="${esc(m.query)}" placeholder="${esc(t('multiSearch.queryPh'))}" />
            </div>
            <div class="fluent-input" style="flex:0 0 210px">
              <input type="password" id="ms-pws" value="${esc(m.passwordsText)}" placeholder="${esc(t('multiSearch.pwsPh'))}" />
            </div>
            <button class="btn-primary" id="ms-run" ${m.searching ? 'disabled' : ''}>${IC.search(14)}<span>${esc(m.searching ? t('multiSearch.searching') : t('multiSearch.runBtn'))}</span></button>
          </div>

          <div class="field-row" style="gap:14px;flex-wrap:wrap">
            <label class="check-line"><input type="checkbox" id="ms-recursive" ${m.recursive ? 'checked' : ''} />${esc(t('multiSearch.recursive'))}</label>
            <label class="check-line"><input type="checkbox" id="ms-regex" ${m.regex ? 'checked' : ''} />${esc(t('multiSearch.regex'))}</label>
            <label class="check-line"><input type="checkbox" id="ms-case" ${!m.icase ? 'checked' : ''} />${esc(t('multiSearch.case'))}</label>
          </div>

          ${m.errorMsg ? `<div class="alert-err">${esc(m.errorMsg)}</div>` : ''}

          ${rep ? `
            <div class="banner-bar" style="border-radius:6px;border:1px solid var(--border-hairline)">
              <span>${esc(t('multiSearch.summary', {
                discovered: rep.archives_discovered,
                searched: rep.archives_searched,
                matched: rep.archives_matched,
                hits: rep.hits.length,
                skipped: rep.archives_skipped_locked > 0 ? t('multiSearch.skippedLocked', { count: rep.archives_skipped_locked }) : '',
                scanned: rep.candidate_chunks,
                total: rep.total_chunks,
                ms: rep.elapsed_ms,
              }))}</span>
            </div>
            <div class="multi-search-list">
              ${rep.hits.length === 0
                ? `<div style="padding:26px;text-align:center;color:var(--text-muted);font-size:12.5px">${esc(t('multiSearch.noHits'))}</div>`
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
                      <button class="row-act" data-ms-open="${i}">${esc(t('common.open'))}</button>
                    </div>
                  </div>
                `).join('')
              }
            </div>
          ` : `<div style="flex:1;display:flex;align-items:center;justify-content:center;color:var(--text-muted);font-size:12.5px">${esc(t('multiSearch.emptyHint'))}</div>`}
        </div>
        <div class="modal-footer">
          <button class="btn-std" id="m-cancel">${esc(t('common.close'))}</button>
        </div>
      </div>
    `;

    const close = () => { state.modal = null; renderModal(); };
    backdrop.querySelector('#m-remote-docs')?.addEventListener('click', () => openDocs('guide/remote#auth'));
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
      if (m.targets.length === 0) { m.errorMsg = t('multiSearch.errNoTargets'); renderModal(); return; }
      if (!m.query.trim()) { m.errorMsg = t('multiSearch.errNoQuery'); renderModal(); return; }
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
          t('status.multiSearchDone', {
            query: m.query.trim(),
            searched: m.report.archives_searched,
            hits: m.report.hits.length,
            ms: m.report.elapsed_ms,
          }),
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
                <span class="key-badge ${s.is_master ? 'master' : ''}">${esc(s.is_master ? t('keys.slotMaster') : t('keys.slotNum', { id: s.slot_id }))}</span>
                <strong>${esc(s.label)}</strong>
              </div>
              <div class="field-row">
                ${!s.is_master ? `<button class="btn-std btn-sm" data-kr-reset-open="${s.slot_id}">${esc(t('keys.resetBtn'))}</button>` : ''}
                ${!s.is_master ? `<button class="btn-ghost btn-sm danger" data-kr-revoke="${s.slot_id}">${esc(t('keys.revokeBtn'))}</button>` : ''}
              </div>
            </div>
            <div class="scope-hint mono">${esc(t('keys.scopesPrefix', { scopes: s.is_master ? t('keys.scopesMasterVal') : (s.scopes.join(', ') || '—') }))}</div>
            ${m.resetSlotId === s.slot_id ? `
              <div class="field-row">
                <div class="fluent-input" style="flex:1;height:28px">
                  <input type="password" id="kr-reset-pw" value="${esc(m.resetPw)}" placeholder="${esc(t('keys.resetPwPh'))}" />
                </div>
                <button class="btn-primary btn-sm" id="kr-reset-confirm">${esc(t('keys.resetConfirmBtn'))}</button>
                <button class="btn-ghost btn-sm" id="kr-reset-cancel">${esc(t('common.cancel'))}</button>
              </div>
            ` : ''}
          </div>
        `).join('')}
      </div>

      <div class="field-box" style="margin-top:4px">
        <span class="field-label" style="margin:0">${esc(t('keys.addHeader'))}</span>
        <div class="field-row">
          <div class="fluent-input" style="flex:0 0 156px">
            <input type="text" id="kr-add-label" value="${esc(m.addLabel)}" placeholder="${esc(t('keys.addRolePh'))}" />
          </div>
          <div class="fluent-input" style="flex:1">
            <input type="password" id="kr-add-pw" value="${esc(m.addPw)}" placeholder="${esc(t('keys.addPwPh'))}" />
          </div>
        </div>
        ${ov.compartments && ov.compartments.length > 0 ? `
          <div>
            <div class="summary-row" style="margin-bottom:5px">
              <span class="scope-chips-label">${esc(t('keys.addPickLabel'))}</span>
              <button type="button" class="btn-ghost btn-sm" id="kr-toggle-all" style="height:22px;color:var(--text-muted)">${esc(m.addSelectedDomains.length === ov.compartments.length ? t('common.deselectAll') : t('common.selectAll'))}</button>
            </div>
            <div class="scope-pick-list">
              ${ov.compartments.map((c) => {
                const sel = m.addSelectedDomains.includes(c.domain_id);
                const list = (c.display_scopes && c.display_scopes.length > 0) ? c.display_scopes : (c.top_prefixes || []);
                const labelText = list.join(', ') || t('keys.domainFallback', { id: c.domain_id });
                const isSingleFile = list.length === 1 && !list[0].endsWith('/') && c.file_count === 1;
                return `
                  <button type="button" class="scope-pick-row ${sel ? 'selected' : ''}" data-kr-dom="${c.domain_id}" title="${esc(list.join(', '))}">
                    <span class="scope-pick-row-left">
                      <span class="chk-btn ${sel ? 'checked' : ''}">${sel ? IC.check() : ''}</span>
                      ${fileIcon(isSingleFile ? 'text' : 'folder', 15)}
                      <span class="scope-pick-path mono">${esc(labelText)}</span>
                    </span>
                    <span class="mono" style="font-size:11.5px;color:var(--text-muted);flex-shrink:0">${esc(t('keys.domainFiles', { count: c.file_count }))}</span>
                  </button>
                `;
              }).join('')}
            </div>
          </div>
        ` : ''}
        <div style="display:flex;justify-content:flex-end">
          <button class="btn-primary btn-sm" id="kr-add-submit">${esc(t('keys.addSubmitBtn', { selTag: m.addSelectedDomains.length > 0 ? t('keys.addSelTag', { count: m.addSelectedDomains.length }) : '' }))}</button>
        </div>
      </div>
    ` : '';

    backdrop.innerHTML = `
      <div class="modal-dialog ${isMulti ? 'wide' : 'compact'}">
        <div class="modal-header">
          <div class="modal-title">${esc(isMulti ? t('keys.titleMulti') : t('keys.titleSingle'))}</div>
          <button class="btn-ghost btn-icon" id="m-close">✕</button>
        </div>
        <div class="modal-body">
          ${isMulti ? `
            <div class="summary-row">
              <span style="font-size:12.5px;color:var(--text-secondary)">${esc(t('keys.activeView'))} <strong style="color:var(--text-primary)">${esc(arc.access_label || t('common.unlocked'))}</strong>${esc(arc.access_is_master ? t('keys.badgeMasterSuffix') : t('keys.badgeScopedSuffix'))}</span>
              <button class="btn-std btn-sm" id="kr-switch-key">${IC.key(13)}<span>${esc(t('banner.switchOtherKey'))}</span></button>
            </div>
          ` : ''}

          ${!canModify ? `<div class="alert-err">${esc(isRemote ? t('keys.errRemote') : t('keys.errSplit'))}</div>` : `
            <div class="field-box">
              <span class="field-label" style="margin:0">${esc(isMulti ? t('keys.changeMultiLabel') : t('keys.changeSingleLabel'))}</span>
              <div class="fluent-input">
                <input type="password" id="kr-old-pw" value="${esc(m.oldPw)}" placeholder="${esc(t('keys.oldPwPh'))}" />
              </div>
              <div class="field-row">
                <div class="fluent-input" style="flex:1"><input type="password" id="kr-new-pw" value="${esc(m.newPw)}" placeholder="${esc(t('keys.newPwPh'))}" /></div>
                <div class="fluent-input" style="flex:1"><input type="password" id="kr-new-pw2" value="${esc(m.newPw2)}" placeholder="${esc(t('keys.newPw2Ph'))}" /></div>
              </div>
              <div style="display:flex;justify-content:flex-end">
                <button class="btn-primary btn-sm" id="kr-passwd-submit">${esc(isMulti ? t('keys.changeMultiBtn') : t('keys.changeSingleBtn'))}</button>
              </div>
            </div>

            ${isMulti ? `
              <div style="display:flex;flex-direction:column;gap:8px">
                <span class="field-label" style="margin:0">${esc(t('keys.adminSection'))}</span>
                ${m.loadingOverview
                  ? `<div class="scope-hint">${esc(t('keys.loadingOverview'))}</div>`
                  : ov
                    ? slotsHtml
                    : `
                      <div class="field-row">
                        <div class="fluent-input" style="flex:1">
                          <input type="password" id="kr-master-pw" value="${esc(m.masterPwInput)}" placeholder="${esc(t('keys.masterPwPh'))}" />
                        </div>
                        <button class="btn-std" id="kr-load-master">${esc(t('keys.loadMasterBtn'))}</button>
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
          <button class="btn-std" id="m-cancel">${esc(t('common.close'))}</button>
        </div>
      </div>
    `;

    const close = () => { state.modal = null; renderModal(); };
    backdrop.querySelector('#m-remote-docs')?.addEventListener('click', () => openDocs('guide/remote#auth'));
    backdrop.querySelector('#m-close')?.addEventListener('click', close);
    backdrop.querySelector('#m-cancel')?.addEventListener('click', close);
    backdrop.querySelector('#kr-switch-key')?.addEventListener('click', () => {
      openPasswordModal({
        mode: arc.is_remote ? 'open_remote' : 'open',
        title: t('pw.titleSwitch'),
        hint: t('pw.hintSwitch'),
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
      if (!m.newPw) { m.errorMsg = t('keys.errEmptyNew'); renderModal(); return; }
      if (m.newPw !== m.newPw2) { m.errorMsg = t('keys.errNewMismatch'); renderModal(); return; }
      m.errorMsg = null;
      m.okMsg = null;
      state.busy = true;
      showProgressModal(isMulti ? t('prog.rekeyMulti') : t('prog.rekeySingle'));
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
        const modeTxt = res.zero_data_rewrite ? t('keys.modeZeroRewrite') : t('keys.modeStreamRekey');
        m.okMsg = t('keys.okPasswd', { mode: modeTxt, ms: res.elapsed_ms });
        setStatus(m.okMsg, 'success');
      } catch (e) {
        m.errorMsg = parseErr(e).message;
        setStatus(t('status.passwdFailed', { msg: m.errorMsg }), 'error');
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
      if (!m.resetPw) { m.errorMsg = t('keys.errEmptyReset'); renderModal(); return; }
      try {
        const res = await invoke('reset_archive_key_password', {
          masterPassword: m.masterPwInput || null,
          slotId: m.resetSlotId,
          newPassword: m.resetPw,
        });
        m.resetSlotId = null;
        m.resetPw = '';
        m.errorMsg = null;
        m.okMsg = t('keys.okReset', { ms: res.elapsed_ms });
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
          m.okMsg = t('keys.okRevoke', { id: slotId, count: res.slot_count, ms: res.elapsed_ms });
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
      const label = m.addLabel.trim() || t('keys.defaultNewLabel');
      if (!m.addPw) { m.errorMsg = t('keys.errAddNoPw'); renderModal(); return; }
      const domainIds = Array.from(new Set(m.addSelectedDomains));
      if (domainIds.length === 0) { m.errorMsg = t('keys.errAddNoDom'); renderModal(); return; }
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
        m.okMsg = t('keys.okAdd', { label, count: res.slot_count, ms: res.elapsed_ms });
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
          <div class="modal-title">${esc(t('split.title'))}</div>
          <button class="btn-ghost btn-icon" id="m-close">✕</button>
        </div>
        <div class="modal-body">
          <div class="scope-hint">
            ${esc(t('split.targetPrefix'))} <span class="mono" style="color:var(--text-primary)">${esc(arc.name)}</span> (${esc(formatBytes(arc.archive_size))})<br/>
            ${esc(t('split.desc'))}
          </div>

          <div>
            <label class="field-label">${esc(t('split.sizeLabel'))}</label>
            <div class="field-row">
              <select class="select-std" id="sp-preset" style="height:32px;flex:1">
                <option value="50M" ${m.preset === '50M' ? 'selected' : ''}>${esc(t('pack.split50M'))}</option>
                <option value="190M" ${m.preset === '190M' ? 'selected' : ''}>${esc(t('pack.split190M'))}</option>
                <option value="1900M" ${m.preset === '1900M' ? 'selected' : ''}>${esc(t('pack.split1900M'))}</option>
                <option value="3900M" ${m.preset === '3900M' ? 'selected' : ''}>${esc(t('pack.split3900M'))}</option>
                <option value="custom" ${m.preset === 'custom' ? 'selected' : ''}>${esc(t('pack.splitCustom'))}</option>
              </select>
              ${m.preset === 'custom' ? `<div class="fluent-input" style="flex:1"><input type="text" id="sp-custom" value="${esc(m.custom)}" placeholder="${esc(t('split.customPh'))}" /></div>` : ''}
            </div>
          </div>

          <label class="check-line">
            <input type="checkbox" id="sp-keep" ${m.keepOriginal ? 'checked' : ''} />
            <span>${esc(t('split.keepOriginal'))}</span>
          </label>

          ${m.errorMsg ? `<div class="alert-err">${esc(m.errorMsg)}</div>` : ''}
          ${m.result ? `
            <div class="alert-ok" style="flex-direction:column;align-items:stretch;gap:8px">
              <div class="summary-row">
                <span>${esc(t('split.doneBanner', { parts: m.result.part_paths.length, ms: m.result.elapsed_ms }))}</span>
                <button class="btn-primary btn-sm" id="sp-open-first">${esc(t('split.openFirst'))}</button>
              </div>
              <div class="mono" style="font-size:11.5px;color:var(--text-secondary);max-height:90px;overflow-y:auto">
                ${m.result.part_paths.map((p) => `<div>${esc(p.split(/[\\/]/).pop() || p)}</div>`).join('')}
              </div>
            </div>
          ` : ''}
        </div>
        <div class="modal-footer">
          <button class="btn-std" id="m-cancel">${esc(t('common.close'))}</button>
          <button class="btn-primary" id="sp-submit">${IC.split(14)}<span>${esc(t('split.submit'))}</span></button>
        </div>
      </div>
    `;

    const close = () => { state.modal = null; renderModal(); };
    backdrop.querySelector('#m-remote-docs')?.addEventListener('click', () => openDocs('guide/remote#auth'));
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
      if (!spec) { m.errorMsg = t('split.errCustom'); renderModal(); return; }
      m.errorMsg = null;
      m.result = null;
      state.busy = true;
      showProgressModal(t('prog.split'));
      try {
        const res = await invoke('split_current_archive', { sizeSpec: spec, keepOriginal: m.keepOriginal });
        if (!m.keepOriginal) {
          state.mountedDrive = null;
          state.archive = null;
          syncWindowTitle();
        }
        m.result = res;
        setStatus(t('status.splitDone', { parts: res.part_paths.length, size: formatBytes(res.total_bytes), ms: res.elapsed_ms }), 'success');
      } catch (e) {
        m.errorMsg = parseErr(e).message;
        setStatus(t('status.splitFailed', { msg: m.errorMsg }), 'error');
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
          <div class="modal-title">${esc(t('mount.title'))}</div>
          <button class="btn-ghost btn-icon" id="m-close">✕</button>
        </div>
        <div class="modal-body">
          <div class="scope-hint">${esc(t('mount.desc'))}</div>
          <div>
            <label class="field-label">${esc(t('mount.driveLabel'))}</label>
            <div class="drive-grid">
              ${m.drives.map((d) => `
                <button type="button" class="drive-pill mono ${m.selected === d ? 'selected' : ''}" data-drv="${esc(d)}">${esc(d)}:</button>
              `).join('')}
            </div>
          </div>
          ${m.errorMsg ? `<div class="alert-err">${esc(m.errorMsg)}</div>` : ''}
        </div>
        <div class="modal-footer">
          <button class="btn-std" id="m-cancel">${esc(t('common.cancel'))}</button>
          <button class="btn-primary" id="mp-submit" ${!m.selected ? 'disabled' : ''}>${IC.drive(14)}<span>${esc(t('mount.submit', { drive: m.selected || 'M' }))}</span></button>
        </div>
      </div>
    `;
    const close = () => { state.modal = null; renderModal(); };
    backdrop.querySelector('#m-remote-docs')?.addEventListener('click', () => openDocs('guide/remote#auth'));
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
        if (
          (state.modal.type === 'security_alert' && state.modal.autoCloseOnDismiss) ||
          (state.modal.type === 'password' && (state.modal.mode === 'quick_extract' || state.modal.mode === 'convert_to' || state.modal.mode === 'quick_convert') && state.modal.autoClose && !state.archive) ||
          ((state.modal.type === 'extract_to' || state.modal.type === 'pack_to' || state.modal.type === 'convert_to') && state.compactMode && !state.archive)
        ) {
          invoke('close_app_window').catch(() => {});
          return;
        }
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

    const modKey = state.platform === 'macos' ? (ev.metaKey && !ev.ctrlKey) : (ev.ctrlKey && !ev.metaKey);
    if (modKey && !ev.altKey) {
      const k = ev.key.toLowerCase();
      if (k === 'o') { ev.preventDefault(); doPickAndOpen(); }
      else if (k === 'n') { ev.preventDefault(); openPackModal([]); }
      else if (k === 'f' && state.archive) {
        ev.preventDefault();
        const s = document.getElementById('search-input');
        if (s) { s.focus(); s.select(); }
      } else if (k === 'a' && !typing && !state.modal && state.archive && !(state.searchContent && state.searchReport)) {
        ev.preventDefault();
        const rows = computeVisibleRows();
        state.selected.clear();
        for (const r of rows) state.selected.add(rowKey(r));
        const scrollEl = document.getElementById('file-table-scroll');
        const savedTop = scrollEl ? scrollEl.scrollTop : 0;
        renderCommandBar();
        renderWorkspace();
        renderStatus();
        const nextScroll = document.getElementById('file-table-scroll');
        if (nextScroll) nextScroll.scrollTop = savedTop;
      }
    } else if (!typing && !state.modal && state.archive && !(state.searchContent && state.searchReport)) {
      if (ev.key === 'Backspace' && state.curDir) {
        ev.preventDefault();
        goUpDir();
      } else if (ev.key === 'ArrowDown' || ev.key === 'ArrowUp') {
        const rows = computeVisibleRows();
        if (rows.length === 0) return;
        ev.preventDefault();
        const curIdx = rows.findIndex((r) => rowKey(r) === state.focusedKey);
        const delta = ev.key === 'ArrowDown' ? 1 : -1;
        let nextIdx = curIdx < 0 ? (delta > 0 ? 0 : rows.length - 1) : curIdx + delta;
        nextIdx = Math.max(0, Math.min(rows.length - 1, nextIdx));
        const nextKey = rowKey(rows[nextIdx]);
        if (ev.shiftKey) {
          const anchorKey = state.selectionAnchorKey || state.focusedKey || nextKey;
          const anchorIdx = Math.max(0, rows.findIndex((r) => rowKey(r) === anchorKey));
          state.selected.clear();
          const lo = Math.min(anchorIdx, nextIdx);
          const hi = Math.max(anchorIdx, nextIdx);
          for (let i = lo; i <= hi; i++) state.selected.add(rowKey(rows[i]));
        } else {
          state.selectionAnchorKey = nextKey;
        }
        state.focusedKey = nextKey;
        const scrollEl = document.getElementById('file-table-scroll');
        const savedTop = scrollEl ? scrollEl.scrollTop : 0;
        if (ev.shiftKey) {
          renderCommandBar();
          renderWorkspace();
          renderStatus();
          const nextScroll = document.getElementById('file-table-scroll');
          if (nextScroll) nextScroll.scrollTop = savedTop;
        } else {
          const ws = document.getElementById('workspace');
          ws?.querySelectorAll('.file-row').forEach((x) => {
            const xk = x.dataset.key;
            x.classList.toggle('selected', xk === nextKey || state.selected.has(xk));
            x.classList.toggle('focused', xk === nextKey);
          });
          refreshInspector();
          renderStatus();
        }
        const targetEl = document.querySelector(`.file-row[data-row-idx="${nextIdx}"]`);
        targetEl?.scrollIntoView({ block: 'nearest' });
      } else if (ev.key === ' ' && state.focusedKey) {
        ev.preventDefault();
        const k = state.focusedKey;
        if (state.selected.has(k)) state.selected.delete(k);
        else state.selected.add(k);
        state.selectionAnchorKey = k;
        const scrollEl = document.getElementById('file-table-scroll');
        const savedTop = scrollEl ? scrollEl.scrollTop : 0;
        renderCommandBar();
        renderWorkspace();
        renderStatus();
        const nextScroll = document.getElementById('file-table-scroll');
        if (nextScroll) nextScroll.scrollTop = savedTop;
      } else if (ev.key === 'Enter' && state.focusedKey) {
        const rows = computeVisibleRows();
        const hit = rows.find((r) => rowKey(r) === state.focusedKey);
        if (hit) {
          ev.preventDefault();
          activateRow(hit);
        }
      }
    }
  });

  async function boot() {
    try {
      document.getElementById('drop-icon').innerHTML = IC.open(36);
      const [init] = await Promise.all([
        invoke('get_init_state'),
        i18n.init(invoke),
      ]);
      state.previewPaneEnabled = !!init.preview_pane_enabled;
      state.version = init.version || '0.2.3';
      state.compactMode = !!init.compact_mode;
      state.platform = init.platform || 'windows';
      state.supportsShellIntegration = init.supports_shell_integration !== false;
      state.supportsVirtualMount = init.supports_virtual_mount !== false;
      state.supportsDragOut = init.supports_drag_out !== false;
      document.body.classList.toggle('compact-mode', state.compactMode);

      invoke('set_ui_lang', { lang: i18n.currentLocale() }).catch(() => {});
      setStatus(t('status.ready'), 'normal', true);
      syncWindowTitle();
      i18n.onChange(() => {
        invoke('set_ui_lang', { lang: i18n.currentLocale() }).catch(() => {});
        if (state.statusIsReady) {
          state.statusText = t('status.ready');
        }
        syncWindowTitle();
        renderAll();
      });

      await listen('mizar-progress', (ev) => {
        if (state.progress && ev.payload) {
          state.progress = {
            ...ev.payload,
            title: state.progress.title || ev.payload.title,
          };
          renderModal();
        }
      });

      await listen('mizar-open-files', async (ev) => {
        const paths = Array.isArray(ev.payload) ? ev.payload : [];
        if (state.busy || paths.length === 0) return;
        if (state.compactMode) applyCompactMode(false);
        if (paths.length === 1) {
          const isArc = await invoke('is_supported_archive_path', { path: paths[0] });
          if (isArc) {
            await doOpenArchive(paths[0], null);
            return;
          }
        }
        await openPackModal(paths);
      });

      const dropOverlay = document.getElementById('drop-overlay');
      await listen('mizar-drag-drop', async (ev) => {
        const p = ev.payload;
        if (!p || state.compactMode || state.draggingOut) return;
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

      // Keep theme in exact sync with Rust window_state.json (fallback to localStorage only if needed)
      const desiredTheme = typeof init.dark === 'boolean' ? (init.dark ? 'dark' : 'light') : state.theme;
      await applyTheme(desiredTheme);

      const st = init.startup;
      if (st && st.kind === 'open') {
        if (/^https?:\/\//i.test(st.path)) {
          await doOpenRemote({ url: st.path });
        } else {
          await doOpenArchive(st.path, null);
        }
      } else if (st && st.kind === 'pack_dialog') {
        const fromCtx = !!st.from_context_menu;
        state.contextMenuSession = fromCtx;
        const list = Array.isArray(st.paths) ? st.paths : (st.path ? [st.path] : []);
        await openPackModal(list, { autoCloseOnSuccess: fromCtx });
      } else if (st && st.kind === 'pack_to_dialog') {
        state.contextMenuSession = true;
        openPackToModal(st.paths || [], st.default_dir || '', st.default_name || 'archive');
      } else if (st && st.kind === 'extract_to_dialog') {
        state.contextMenuSession = true;
        openExtractToModal(st.archive || '', st.default_dir || '', st.folder_name || 'extracted');
      } else if (st && st.kind === 'convert_to_dialog') {
        state.contextMenuSession = true;
        openConvertToModal(st.archive || '', st.default_dir || '', st.default_name || 'archive', st.source_format || '', !!st.source_encrypted);
      } else if (st && st.kind === 'quick_pack') {
        state.contextMenuSession = true;
        await doQuickPack(st.tier, st.target, true);
      } else if (st && st.kind === 'quick_pack_legacy') {
        state.contextMenuSession = true;
        await doQuickPackLegacy(st.format, st.target, true);
      } else if (st && st.kind === 'quick_extract') {
        state.contextMenuSession = true;
        await doQuickExtract(st.archive, st.to_subfolder, null, true);
      } else if (st && st.kind === 'quick_convert') {
        state.contextMenuSession = true;
        await doConvertLegacy(st.tier, st.input, true);
      }
    } catch (e) {
      setStatus(t('status.initFailed', { msg: parseErr(e).message }), 'error');
      renderAll();
    }
  }

  boot();
})();
