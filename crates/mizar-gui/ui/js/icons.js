/* Mizar GUI — icons.js */
import { state } from './state.js';

/* ---------------- Fluent SVG Icons ---------------- */

export const IC = {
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
  columns: (s = 14) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="14" height="12" rx="1.8"/><path d="M7.7 4v12M12.3 4v12"/></svg>`,
  copy: (s = 12) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><rect x="7" y="7" width="9.5" height="9.5" rx="1.6"/><path d="M13 7V5.2A1.7 1.7 0 0011.3 3.5H5.2A1.7 1.7 0 003.5 5.2v6.1A1.7 1.7 0 005.2 13H7"/></svg>`,
  settings: (s = 15) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="10" cy="10" r="2.6"/><path d="M8.5 3.1h3l.45 1.85a5.5 5.5 0 011.38.79l1.82-.56 1.5 2.6-1.37 1.3c.08.3.12.61.12.92s-.04.62-.12.92l1.37 1.3-1.5 2.6-1.82-.56a5.5 5.5 0 01-1.38.79L11.5 16.9h-3l-.45-1.85a5.5 5.5 0 01-1.38-.79l-1.82.56-1.5-2.6 1.37-1.3A5.6 5.6 0 014.6 10c0-.31.04-.62.12-.92l-1.37-1.3 1.5-2.6 1.82.56a5.5 5.5 0 011.38-.79L8.5 3.1z"/></svg>`,
  monitor: (s = 15) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="2.8" y="3.8" width="14.4" height="9.6" rx="1.6"/><path d="M7.2 16.2h5.6M10 13.4v2.8"/></svg>`,
  update: (s = 15) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.55" stroke-linecap="round" stroke-linejoin="round"><path d="M16.2 10a6.2 6.2 0 11-1.6-4.15"/><path d="M16.4 3.6v3.1h-3.1"/><path d="M10 7.2v4.6m0 0l-2-2m2 2l2-2"/></svg>`,
  zap: (s = 14) => `<svg width="${s}" height="${s}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.55" stroke-linecap="round" stroke-linejoin="round"><path d="M11.2 2.8L4.8 11h4.8l-.8 6.2 6.4-8.2h-4.8l.8-6.2z"/></svg>`,
};

export function fileIcon(kind, sz = 18) {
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

