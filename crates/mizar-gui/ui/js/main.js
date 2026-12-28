/* Mizar GUI — main.js */
import { DEFAULT_SHELL_MENU, applyCompactMode, computeVisibleRows, i18n, invoke, listen, parseErr, rowKey, state, syncWindowTitle, t } from './state.js';
import { IC } from './icons.js';
import { activateRow, applyTheme, doConvertLegacy, doOpenArchive, doOpenRemote, doPickAndOpen, doPreviewImage, doQuickExtract, doQuickPack, doQuickPackLegacy, openConvertToModal, openExtractToModal, openPackModal, openPackToModal, openSettingsModal, refreshPackScopeCandidates, runSilentUpdateCheck, syncSystemThemeIfNeeded } from './actions.js';
import { clearSearch, goUpDir, hideContextMenu, refreshInspector, renderAll, renderCommandBar, renderStatus, renderWorkspace, setStatus } from './workspace.js';
import { renderModal } from './modals.js';
import { patchUpdateProgressUI } from './modals_settings.js';

/* ---------------- Global Events & Startup ---------------- */

document.addEventListener('click', () => hideContextMenu());
document.addEventListener('keydown', (ev) => {
  const tag = (ev.target && ev.target.tagName) || '';
  const typing = tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT';

  if (ev.key === 'Escape') {
    hideContextMenu();
    if (state.modal && !state.progress && !state.busy && !state.updateDownloading && !state.updateRestarting) {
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
    if (state.updateDownloading || state.updateRestarting) {
      const k = ev.key.toLowerCase();
      if (k === 'o' || k === 'n' || k === ',') {
        ev.preventDefault();
        return;
      }
    }
    const k = ev.key.toLowerCase();
    if (k === 'o') { ev.preventDefault(); doPickAndOpen(); }
    else if (k === 'n') { ev.preventDefault(); openPackModal([]); }
    else if (k === ',' && !state.compactMode) { ev.preventDefault(); openSettingsModal('general'); }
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
    if (init.shell_menu && typeof init.shell_menu === 'object') {
      state.shellMenu = { ...DEFAULT_SHELL_MENU, ...init.shell_menu };
    }
    state.rememberPasswords = init.remember_passwords !== false;
    state.smartExtractInGui = init.smart_extract_in_gui !== false;
    state.savedPasswordCount = Number(init.saved_password_count) || 0;
    state.autoCheckUpdates = init.auto_check_updates !== false;
    state.updateMirror = init.update_mirror || 'auto';
    state.customUpdateMirror = init.custom_update_mirror || '';
    state.skippedUpdateVersion = init.skipped_update_version || null;
    state.installMode = init.install_mode || 'windows_setup';
    state.version = init.version || '0.2.4';
    state.compactMode = !!init.compact_mode;
    state.platform = init.platform || 'windows';
    state.supportsShellIntegration = init.supports_shell_integration !== false;
    state.supportsVirtualMount = init.supports_virtual_mount !== false;
    state.supportsDragOut = init.supports_drag_out !== false;
    state.supportsSecretStorage = init.supports_secret_storage !== false;
    if (!state.supportsSecretStorage) {
      state.rememberPasswords = false;
    }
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

    await listen('mizar-update-progress', (ev) => {
      if (!state.updateDownloading || !ev.payload) return;
      state.updateProgress = ev.payload;
      if (state.modal && state.modal.type === 'settings' && state.modal.tab === 'updates') {
        if (!patchUpdateProgressUI(ev.payload)) {
          const pane = document.getElementById('settings-pane');
          const savedTop = pane ? pane.scrollTop : 0;
          renderModal();
          const nextPane = document.getElementById('settings-pane');
          if (nextPane) nextPane.scrollTop = savedTop;
        }
      }
    });

    await listen('mizar-open-files', async (ev) => {
      const paths = Array.isArray(ev.payload) ? ev.payload : [];
      if (state.busy || state.updateDownloading || state.updateRestarting || paths.length === 0) return;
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
        if (state.busy || state.updateDownloading || state.updateRestarting || !p.paths || p.paths.length === 0) return;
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

    // Live OS light/dark theme listeners when themeMode === 'system'
    await listen('mizar-os-theme-changed', (ev) => {
      const dark = typeof ev.payload === 'boolean'
        ? ev.payload
        : (ev.payload && typeof ev.payload.dark === 'boolean' ? ev.payload.dark : null);
      syncSystemThemeIfNeeded(dark);
    });
    try {
      const mq = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)');
      if (mq) {
        const onSysTheme = () => { syncSystemThemeIfNeeded(); };
        if (mq.addEventListener) mq.addEventListener('change', onSysTheme);
        else if (mq.addListener) mq.addListener(onSysTheme);
      }
    } catch {}

    // Keep theme mode in exact sync with Rust window_state.json
    const desiredMode = (init.theme_mode === 'system' || init.theme_mode === 'light' || init.theme_mode === 'dark')
      ? init.theme_mode
      : (typeof init.dark === 'boolean' ? (init.dark ? 'dark' : 'light') : state.themeMode);
    await applyTheme(desiredMode);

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
      const mode = st.extract_mode || (st.to_subfolder ? 'subfolder' : 'here');
      await doQuickExtract(st.archive, mode === 'subfolder', null, true, null, false, mode);
    } else if (st && st.kind === 'quick_convert') {
      state.contextMenuSession = true;
      await doConvertLegacy(st.tier, st.input, true);
    }

    if (!state.compactMode && state.autoCheckUpdates) {
      setTimeout(() => {
        runSilentUpdateCheck();
      }, 2500);
    }
  } catch (e) {
    setStatus(t('status.initFailed', { msg: parseErr(e).message }), 'error');
    renderAll();
  }
}

boot();
