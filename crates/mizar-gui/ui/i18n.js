/* Mizar i18n Runtime — Standard BCP 47 JSON Locales + External Translator Override (Zero Deps) */
(() => {
  'use strict';

  const STORAGE_KEY = 'mizar_locale_v1';
  const KNOWN_NATIVE_NAMES = {
    en: 'English',
    'zh-CN': '简体中文',
    'zh-TW': '繁體中文',
    'zh-HK': '繁體中文 (香港)',
    ja: '日本語',
    ko: '한국어',
    de: 'Deutsch',
    fr: 'Français',
    es: 'Español',
    pt: 'Português',
    'pt-BR': 'Português (Brasil)',
    ru: 'Русский',
    it: 'Italiano',
    nl: 'Nederlands',
    pl: 'Polski',
    tr: 'Türkçe',
    vi: 'Tiếng Việt',
    th: 'ไทย',
    uk: 'Українська',
  };

  let manifest = []; // Built-in index.json entries
  let baseStrings = {}; // en.json fallback
  let builtinCache = new Map(); // code -> Record<string, string>
  let externalMap = new Map(); // code -> { code, name, source, strings }
  let activeCode = 'en';
  let activeStrings = {};
  const listeners = new Set();

  function normalizeCode(raw) {
    if (!raw || typeof raw !== 'string') return '';
    return raw.trim().replace(/_/g, '-');
  }

  function availableCodes() {
    const set = new Set();
    for (const m of manifest) set.add(m.code);
    for (const code of externalMap.keys()) set.add(code);
    return Array.from(set);
  }

  function resolveBestLocale(preferredList) {
    const codes = availableCodes();
    const lowerMap = new Map(codes.map((c) => [c.toLowerCase(), c]));

    for (const raw of preferredList) {
      const norm = normalizeCode(raw);
      if (!norm) continue;
      const lc = norm.toLowerCase();
      if (lowerMap.has(lc)) return lowerMap.get(lc);

      // Chinese script & region smart matching
      if (lc.startsWith('zh')) {
        if (lc.includes('hant') || lc.includes('tw') || lc.includes('hk') || lc.includes('mo')) {
          if (lowerMap.has('zh-tw')) return lowerMap.get('zh-tw');
        }
        if (lowerMap.has('zh-cn')) return lowerMap.get('zh-cn');
      }

      // Base language prefix match (e.g. en-US -> en, ja-JP -> ja)
      const base = lc.split('-')[0];
      if (lowerMap.has(base)) return lowerMap.get(base);
      const prefixHit = codes.find((c) => c.toLowerCase().startsWith(base + '-'));
      if (prefixHit) return prefixHit;
    }

    return lowerMap.get('en') || codes[0] || 'en';
  }

  async function fetchJson(url) {
    const res = await fetch(url, { cache: 'no-store' });
    if (!res.ok) throw new Error(`HTTP ${res.status} loading ${url}`);
    return await res.json();
  }

  async function loadBuiltinLocale(code) {
    if (builtinCache.has(code)) return builtinCache.get(code);
    const entry = manifest.find((m) => m.code === code);
    if (!entry) return {};
    try {
      const data = await fetchJson(`./locales/${entry.file}`);
      builtinCache.set(code, data && typeof data === 'object' ? data : {});
      return builtinCache.get(code);
    } catch {
      return {};
    }
  }

  async function loadExternalFromBackend(invokeFn) {
    externalMap.clear();
    if (typeof invokeFn !== 'function') return;
    try {
      const list = await invokeFn('list_external_locales');
      if (Array.isArray(list)) {
        for (const item of list) {
          if (item && item.code && item.strings && typeof item.strings === 'object') {
            externalMap.set(item.code, item);
          }
        }
      }
    } catch {
      // Ignore if running outside Tauri or directory unreadable
    }
  }

  async function activateLocale(code, persist = false) {
    const resolved = resolveBestLocale([code]);
    const builtin = await loadBuiltinLocale(resolved);
    const ext = externalMap.get(resolved);
    activeCode = resolved;
    activeStrings = Object.assign({}, baseStrings, builtin, ext ? ext.strings : {});
    document.documentElement.lang = resolved;
    if (persist) {
      try {
        localStorage.setItem(STORAGE_KEY, resolved);
      } catch {}
    }
    applyStaticDom();
    for (const fn of listeners) {
      try {
        fn(resolved);
      } catch {}
    }
    return resolved;
  }

  function t(key, params) {
    let text = activeStrings[key];
    if (text === undefined) text = baseStrings[key];
    if (text === undefined) return key;
    if (params && typeof params === 'object') {
      text = text.replace(/\{([a-zA-Z0-9_]+)\}/g, (match, name) => {
        return Object.prototype.hasOwnProperty.call(params, name) ? String(params[name]) : match;
      });
    }
    return text;
  }

  function applyStaticDom() {
    document.querySelectorAll('[data-i18n]').forEach((el) => {
      const key = el.getAttribute('data-i18n');
      if (key) el.textContent = t(key);
    });
    document.querySelectorAll('[data-i18n-title]').forEach((el) => {
      const key = el.getAttribute('data-i18n-title');
      if (key) el.setAttribute('title', t(key));
    });
    document.querySelectorAll('[data-i18n-placeholder]').forEach((el) => {
      const key = el.getAttribute('data-i18n-placeholder');
      if (key) el.setAttribute('placeholder', t(key));
    });
  }

  function listLocales() {
    const out = [];
    const seen = new Set();
    for (const m of manifest) {
      seen.add(m.code);
      const ext = externalMap.get(m.code);
      out.push({
        code: m.code,
        name: m.name || m.code,
        nativeName: (ext && ext.name) || m.nativeName || KNOWN_NATIVE_NAMES[m.code] || m.code,
        shortLabel: m.shortLabel || m.code.toUpperCase(),
        isExternal: false,
        hasOverride: !!ext,
      });
    }
    for (const [code, ext] of externalMap.entries()) {
      if (seen.has(code)) continue;
      out.push({
        code,
        name: ext.name || code,
        nativeName: ext.name || KNOWN_NATIVE_NAMES[code] || code,
        shortLabel: code.slice(0, 5),
        isExternal: true,
        hasOverride: true,
      });
    }
    return out;
  }

  function shortLabel() {
    const item = listLocales().find((l) => l.code === activeCode);
    return item ? item.shortLabel : activeCode;
  }

  async function init(invokeFn) {
    try {
      const idx = await fetchJson('./locales/index.json');
      if (Array.isArray(idx)) manifest = idx;
    } catch {
      manifest = [
        { code: 'en', name: 'English', nativeName: 'English', shortLabel: 'EN', file: 'en.json' },
      ];
    }

    baseStrings = await loadBuiltinLocale('en');
    await loadExternalFromBackend(invokeFn);

    const saved = (() => {
      try {
        return localStorage.getItem(STORAGE_KEY);
      } catch {
        return null;
      }
    })();
    const browserLangs = Array.isArray(navigator.languages) && navigator.languages.length > 0
      ? navigator.languages
      : [navigator.language || 'en'];
    const candidates = saved ? [saved, ...browserLangs] : [...browserLangs];
    await activateLocale(resolveBestLocale(candidates), false);
    return activeCode;
  }

  async function reloadExternal(invokeFn) {
    await loadExternalFromBackend(invokeFn);
    await activateLocale(activeCode, false);
    return listLocales();
  }

  function onChange(fn) {
    listeners.add(fn);
    return () => listeners.delete(fn);
  }

  window.MizarI18n = {
    init,
    t,
    setLocale: (code) => activateLocale(code, true),
    reloadExternal,
    listLocales,
    currentLocale: () => activeCode,
    shortLabel,
    applyStaticDom,
    onChange,
  };
})();
