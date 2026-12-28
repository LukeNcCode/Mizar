/* Mizar GUI — actions.js */
import { DEFAULT_SHELL_MENU, THEME_KEY, THEME_MODE_KEY, applyCompactMode, calcSavedPct, currentSiblingImages, formatBytes, formatEncryption, formatTier, i18n, invoke, isSecurityAlertError, packFormatExt, parseErr, recordRecent, resolveThemeMode, state, stripArchiveStemJs, syncWindowTitle, t } from './state.js';
import { enterDir, refreshInspector, renderAll, renderCommandBar, renderWorkspace, setStatus } from './workspace.js';
import { renderModal } from './modals.js';

/* ---------------- Theme Sync ---------------- */

export async function applyTheme(modeOrTheme) {
  const mode = (modeOrTheme === 'system' || modeOrTheme === 'dark' || modeOrTheme === 'light')
    ? modeOrTheme
    : 'system';
  let effective = resolveThemeMode(mode);
  state.themeMode = mode;
  state.theme = effective;
  document.documentElement.dataset.theme = effective;
  try {
    const resolvedDark = await invoke('set_window_theme', { dark: effective === 'dark', mode });
    if (typeof resolvedDark === 'boolean') {
      effective = resolvedDark ? 'dark' : 'light';
      state.theme = effective;
      document.documentElement.dataset.theme = effective;
    }
  } catch {}
  try {
    localStorage.setItem(THEME_MODE_KEY, mode);
    localStorage.setItem(THEME_KEY, effective);
  } catch {}
  renderAll();
}

export async function syncSystemThemeIfNeeded(explicitDark = null) {
  if (state.themeMode !== 'system') return;
  let next = typeof explicitDark === 'boolean'
    ? (explicitDark ? 'dark' : 'light')
    : resolveThemeMode('system');
  if (explicitDark === null) {
    try {
      const resolvedDark = await invoke('set_window_theme', { dark: next === 'dark', mode: 'system' });
      if (typeof resolvedDark === 'boolean') {
        next = resolvedDark ? 'dark' : 'light';
      }
    } catch {}
  }
  if (next === state.theme) return;
  state.theme = next;
  document.documentElement.dataset.theme = next;
  try {
    localStorage.setItem(THEME_KEY, next);
  } catch {}
  renderAll();
}


export function activateRow(r) {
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

export async function doDragOutRows(dragPaths) {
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
      promptUnlockThen(t('pw.errExtract'), () => {
        setStatus(t('status.unlockedDragHint'), 'success');
      });
    } else if (isSecurityAlertError(err)) {
      openSecurityAlertModal(err, { targetPath: state.archive ? state.archive.path : '' });
    }
    setStatus(t('status.dragFailed', { msg: err.message }), 'error');
  } finally {
    state.draggingOut = false;
  }
}


export function openSecurityAlertModal(err, opts = {}) {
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

export async function closeAppAfterQuickAction() {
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

export function isArchiveLocked() {
  return !!(state.archive && state.archive.is_encrypted && !state.archive.is_unlocked);
}

function promptUnlockThen(errorMsg, onUnlocked) {
  if (!state.archive) return;
  openPasswordModal({
    mode: state.archive.is_remote ? 'open_remote' : 'open',
    targetPath: state.archive.path,
    errorMsg,
    onUnlocked,
  });
}

function applyOpenedArchive(arc) {
  const sameArchive = !!(state.archive && state.archive.path === arc.path);
  state.archive = arc;
  state.mountedDrive = null;
  if (sameArchive) {
    const validKeys = new Set();
    const validDirs = new Set(['']);
    for (const f of arc.files || []) {
      validKeys.add(f.path);
      const parts = f.path.split('/');
      for (let i = 1; i < parts.length; i++) {
        const d = parts.slice(0, i).join('/');
        validKeys.add(d);
        validDirs.add(d);
      }
    }
    if (!validDirs.has(state.curDir)) state.curDir = '';
    state.expandedDirs = new Set(Array.from(state.expandedDirs).filter((d) => validDirs.has(d)));
    state.expandedDirs.add('');
    state.selected = new Set(Array.from(state.selected).filter((k) => validKeys.has(k)));
    if (state.focusedKey && !validKeys.has(state.focusedKey)) state.focusedKey = null;
    state.searchReport = null;
  } else {
    state.curDir = '';
    state.expandedDirs = new Set(['']);
    state.selected.clear();
    state.focusedKey = null;
    state.searchQuery = '';
    state.searchReport = null;
  }
  state.searchContent = arc.kind === 'mizar';
}

export async function doOpenArchive(path, password = null, rememberPassword = null, opts = {}) {
  if (!path) return false;
  state.busy = true;
  setStatus(t('status.opening', { path }), 'normal');
  renderCommandBar();
  let ok = false;
  try {
    const arc = await invoke('open_archive', { path, password, rememberPassword });
    applyOpenedArchive(arc);
    if (state.modal && state.modal.type === 'password') {
      state.modal = null;
    }
    recordRecent(arc);
    syncWindowTitle();
    const snapTag = arc.total_snapshots > 1 ? t('status.tagSnapshots', { count: arc.total_snapshots }) : '';
    const volTag = arc.volume_count > 1 ? t('status.tagVolumes', { count: arc.volume_count }) : '';
    const keyTag = arc.is_multi_scope && arc.access_label ? t('status.tagKey', { label: arc.access_label }) : '';
    const unlockTag = arc.auto_unlocked ? t('status.autoUnlockedTag') : '';
    setStatus(
      arc.kind === 'legacy'
        ? `${t('status.openedLegacy', { tier: formatTier(arc), name: arc.name, count: arc.files.length })}${unlockTag}`
        : `${t('status.openedMizar', { name: arc.name, count: arc.files.length, tier: formatTier(arc), volTag, snapTag, keyTag })}${unlockTag}`,
      arc.auto_unlocked ? 'success' : 'normal'
    );
    ok = true;
  } catch (e) {
    const err = parseErr(e);
    if (err.code === 'PASSWORD_REQUIRED' || err.code === 'WRONG_PASSWORD') {
      openPasswordModal({
        mode: 'open',
        targetPath: path,
        errorMsg: err.message,
        onUnlocked: opts.onUnlocked || null,
      });
    } else if (isSecurityAlertError(err)) {
      openSecurityAlertModal(err, { targetPath: path });
    }
    setStatus(err.message, 'error');
  } finally {
    state.busy = false;
    renderAll();
  }
  return ok;
}


export async function refreshRemoteStats() {
  if (!state.archive || !state.archive.is_remote) return;
  try {
    const st = await invoke('get_remote_stats');
    if (st && state.archive) {
      state.archive.remote_stats = st;
    }
  } catch {}
}

export async function doOpenRemote(opts) {
  const url = (opts && opts.url || '').trim();
  if (!url) return false;
  state.busy = true;
  setStatus(t('status.connectingRemote', { url }), 'normal');
  renderCommandBar();
  let ok = false;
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
    applyOpenedArchive(arc);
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
    ok = true;
  } catch (e) {
    const err = parseErr(e);
    if (err.code === 'PASSWORD_REQUIRED' || err.code === 'WRONG_PASSWORD') {
      openPasswordModal({
        mode: 'open_remote',
        targetPath: url,
        errorMsg: err.message,
        onUnlocked: opts.onUnlocked || null,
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
  return ok;
}

export async function doPickAndOpen() {
  const picked = await invoke('pick_open_archive');
  if (picked) {
    await doOpenArchive(picked, null);
  }
}

export async function doExtract(selectedOnly = false, explicitDestDir = null, explicitSelectedPaths = null) {
  if (!state.archive || state.busy) return;
  const selectedPaths = Array.isArray(explicitSelectedPaths)
    ? [...explicitSelectedPaths]
    : (selectedOnly ? Array.from(state.selected) : []);
  if (isArchiveLocked()) {
    promptUnlockThen(t('pw.errExtract'), () => doExtract(selectedOnly, explicitDestDir, selectedPaths));
    return;
  }
  let destDir = explicitDestDir;
  if (!destDir) {
    state.busy = true;
    renderCommandBar();
    try {
      destDir = await invoke('pick_extract_dir');
    } finally {
      state.busy = false;
    }
    if (!destDir) {
      setStatus(t('status.extractCancelled'), 'normal');
      renderCommandBar();
      return;
    }
  }
  state.busy = true;
  showProgressModal(
    selectedPaths.length > 0
      ? t('prog.extractSelected', { count: selectedPaths.length })
      : t('prog.extractAll')
  );
  try {
    const res = await invoke('extract_archive', {
      req: {
        dest_dir: destDir,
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
      promptUnlockThen(t('pw.errExtract'), () => doExtract(selectedOnly, destDir, selectedPaths));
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

export async function doQuickExtract(
  archivePath,
  toSubfolder,
  password = null,
  autoClose = false,
  destDir = null,
  overwrite = false,
  extractMode = null,
  rememberPassword = null
) {
  const mode = extractMode || (toSubfolder ? 'subfolder' : 'here');
  state.busy = true;
  state.modal = null;
  showProgressModal(
    mode === 'smart'
      ? t('prog.quickExtractSmart')
      : mode === 'subfolder'
        ? t('prog.quickExtractSub')
        : t('prog.quickExtractHere')
  );
  let shouldAutoClose = false;
  try {
    const res = await invoke('extract_archive', {
      req: {
        dest_dir: destDir || null,
        selected_paths: [],
        quick_archive: archivePath,
        quick_to_subfolder: mode === 'subfolder',
        extract_mode: mode,
        password,
        remember_password: rememberPassword,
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
        toSubfolder: mode === 'subfolder',
        extractMode: mode,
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

export async function doQuickPack(tier, targetPath, autoClose = false) {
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

export async function doQuickPackLegacy(format, targetPath, autoClose = false) {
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

export async function doConvertLegacy(tier, inputPath = null, autoClose = false, password = null) {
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

export async function doConvertArchiveTo(inputPath, outputPath, targetFormat, password = null, overwrite = false, autoClose = false, preservePassword = true, rememberPassword = null) {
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
        remember_password: rememberPassword,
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

export async function doExtractSingle(archivePath) {
  if (!state.archive || state.busy) return;
  if (isArchiveLocked()) {
    promptUnlockThen(t('pw.errExtract'), () => doExtractSingle(archivePath));
    return;
  }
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
    } else if (err.code === 'PASSWORD_REQUIRED' || err.code === 'WRONG_PASSWORD') {
      promptUnlockThen(t('pw.errExtract'), () => doExtractSingle(archivePath));
      setStatus(err.message, 'error');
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

export async function doAppend(asFolder, explicitInputs = null) {
  if (!state.archive || state.archive.kind !== 'mizar' || state.busy) return;
  if (isArchiveLocked()) {
    promptUnlockThen(t('pw.errAppend'), () => doAppend(asFolder, explicitInputs));
    return;
  }
  let inputs = Array.isArray(explicitInputs) ? [...explicitInputs] : [];
  if (inputs.length === 0) {
    if (asFolder) {
      const folder = await invoke('pick_pack_folder');
      if (folder) inputs = [folder];
    } else {
      inputs = await invoke('pick_pack_files');
    }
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
    if (err.code === 'PASSWORD_REQUIRED' || err.code === 'WRONG_PASSWORD') {
      promptUnlockThen(t('pw.errAppend'), () => doAppend(asFolder, inputs));
    }
    setStatus(t('status.appendFailed', { msg: err.message }), 'error');
  } finally {
    state.busy = false;
    hideProgressModal();
    renderAll();
  }
}

export async function doRemoveSelected(explicitTargets = null) {
  if (!state.archive || state.archive.kind !== 'mizar' || state.busy) return;
  const targets = explicitTargets ? [...explicitTargets] : Array.from(state.selected);
  if (targets.length === 0) return;
  if (isArchiveLocked()) {
    promptUnlockThen(t('pw.errRemove'), () => doRemoveSelected(targets));
    return;
  }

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
    if (err.code === 'PASSWORD_REQUIRED' || err.code === 'WRONG_PASSWORD') {
      promptUnlockThen(t('pw.errRemove'), () => doRemoveSelected(targets));
    }
    setStatus(t('status.removeFailed', { msg: err.message }), 'error');
  } finally {
    state.busy = false;
    hideProgressModal();
    renderAll();
  }
}

export async function doCompactArchive() {
  if (!state.archive || state.archive.kind !== 'mizar' || state.busy) return;
  if (isArchiveLocked()) {
    promptUnlockThen(t('pw.errCompact'), () => doCompactArchive());
    return;
  }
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
    if (err.code === 'PASSWORD_REQUIRED' || err.code === 'WRONG_PASSWORD') {
      promptUnlockThen(t('pw.errCompact'), () => doCompactArchive());
    }
    setStatus(t('status.compactFailed', { msg: err.message }), 'error');
  } finally {
    state.busy = false;
    hideProgressModal();
    renderAll();
  }
}

export async function reloadCurrentArchive() {
  if (!state.archive) return;
  state.archive = await invoke('reload_archive');
  state.searchReport = null;
  syncWindowTitle();
}

export async function doVerify() {
  if (!state.archive || state.archive.kind !== 'mizar' || state.busy) return;
  if (isArchiveLocked()) {
    promptUnlockThen(t('pw.errVerify'), () => doVerify());
    return;
  }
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
    if (err.code === 'PASSWORD_REQUIRED' || err.code === 'WRONG_PASSWORD') {
      promptUnlockThen(t('pw.errVerify'), () => doVerify());
    } else if (isSecurityAlertError(err)) {
      openSecurityAlertModal(err, { targetPath: state.archive ? state.archive.path : '' });
    }
    setStatus(t('status.verifyFail', { msg: err.message }), 'error');
  } finally {
    state.busy = false;
    renderAll();
  }
}

export async function doSearch() {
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
  if (isArchiveLocked()) {
    promptUnlockThen(t('pw.errSearch'), () => doSearch());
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
    if (err.code === 'PASSWORD_REQUIRED' || err.code === 'WRONG_PASSWORD') {
      promptUnlockThen(t('pw.errSearch'), () => doSearch());
    }
    setStatus(t('status.searchFailed', { msg: err.message }), 'error');
  } finally {
    state.busy = false;
    renderAll();
  }
}

export async function doOpenNative(archivePath) {
  if (!state.archive || state.busy) return;
  if (isArchiveLocked()) {
    promptUnlockThen(t('pw.errOpen'), () => doOpenNative(archivePath));
    return;
  }
  state.busy = true;
  setStatus(t('status.openingNative', { path: archivePath }), 'normal');
  try {
    await invoke('open_native', { archivePath });
    await refreshRemoteStats();
    setStatus(t('status.openedNative', { path: archivePath }), 'success');
  } catch (e) {
    const err = parseErr(e);
    if (err.code === 'PASSWORD_REQUIRED' || err.code === 'WRONG_PASSWORD') {
      promptUnlockThen(t('pw.errOpen'), () => doOpenNative(archivePath));
    } else if (isSecurityAlertError(err)) {
      openSecurityAlertModal(err, { targetPath: archivePath });
    }
    setStatus(t('status.openNativeFailed', { msg: err.message }), 'error');
  } finally {
    state.busy = false;
    renderAll();
  }
}

export async function doPreviewText(archivePath, highlightLine = null) {
  if (!state.archive || state.busy) return;
  if (isArchiveLocked()) {
    promptUnlockThen(t('pw.errPreview'), () => doPreviewText(archivePath, highlightLine));
    return;
  }
  state.busy = true;
  setStatus(t('status.readingText', { path: archivePath }), 'normal');
  try {
    const data = await invoke('preview_text', { archivePath, highlightLine });
    await refreshRemoteStats();
    state.modal = { type: 'text_preview', data };
    setStatus(t('status.previewTextOk', { path: archivePath }), 'success');
  } catch (e) {
    const err = parseErr(e);
    if (err.code === 'PASSWORD_REQUIRED' || err.code === 'WRONG_PASSWORD') {
      promptUnlockThen(t('pw.errPreview'), () => doPreviewText(archivePath, highlightLine));
    } else if (isSecurityAlertError(err)) {
      openSecurityAlertModal(err, { targetPath: archivePath });
    }
    setStatus(t('status.previewTextFailed', { msg: err.message }), 'error');
  } finally {
    state.busy = false;
    renderAll();
  }
}

export async function doPreviewImage(archivePath, siblings = null) {
  if (!state.archive || state.busy) return;
  const sibs = siblings || currentSiblingImages();
  if (isArchiveLocked()) {
    promptUnlockThen(t('pw.errImg'), () => doPreviewImage(archivePath, sibs));
    return;
  }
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
    if (err.code === 'PASSWORD_REQUIRED' || err.code === 'WRONG_PASSWORD') {
      promptUnlockThen(t('pw.errImg'), () => doPreviewImage(archivePath, sibs));
    } else if (isSecurityAlertError(err)) {
      openSecurityAlertModal(err, { targetPath: archivePath });
    }
    setStatus(t('status.previewImgFailed', { msg: err.message }), 'error');
  } finally {
    state.busy = false;
    renderAll();
  }
}

export async function doApplyShellSettings(enabled, config) {
  if (state.shellBusy) return null;
  state.shellBusy = true;
  try {
    const merged = { ...DEFAULT_SHELL_MENU, ...(config || {}) };
    const res = await invoke('apply_shell_settings', { enabled: !!enabled, config: merged });
    state.previewPaneEnabled = !!res.enabled;
    state.shellMenu = merged;
    setStatus(
      res.message || (state.previewPaneEnabled ? t('status.shellToggleOn') : t('status.shellToggleOff')),
      state.previewPaneEnabled ? 'success' : 'normal'
    );
    renderCommandBar();
    refreshInspector();
    return res;
  } catch (e) {
    const msg = parseErr(e).message;
    setStatus(t('status.shellToggleFailed', { msg }), 'error');
    throw e;
  } finally {
    state.shellBusy = false;
  }
}

export async function doSaveGeneralPrefs(rememberPasswords, smartExtractInGui) {
  state.rememberPasswords = !!rememberPasswords;
  state.smartExtractInGui = !!smartExtractInGui;
  try {
    await invoke('set_general_prefs', {
      rememberPasswords: state.rememberPasswords,
      smartExtractInGui: state.smartExtractInGui,
    });
  } catch (e) {
    setStatus(parseErr(e).message, 'error');
  }
}

export async function runSilentUpdateCheck() {
  if (state.compactMode || !state.autoCheckUpdates || state.updateDownloading || state.updateChecking) return;
  const seq = ++state.updateCheckSeq;
  try {
    const res = await invoke('check_for_update', {
      mirrorOverride: null,
      customMirrorOverride: null,
    });
    if (seq !== state.updateCheckSeq) return;
    state.updateInfo = res;
    if (res && res.has_update && !res.is_skipped) {
      renderCommandBar();
      renderStatus();
    }
    if (state.modal && state.modal.type === 'settings' && state.modal.tab === 'updates') {
      renderModal();
    }
  } catch {
    // Silent background check never disturbs offline users.
  }
}

export async function loadUpdateSettings() {
  const cfg = await invoke('get_update_settings');
  state.autoCheckUpdates = cfg.auto_check_updates !== false;
  state.updateMirror = cfg.update_mirror || 'auto';
  state.customUpdateMirror = cfg.custom_update_mirror || '';
  state.skippedUpdateVersion = cfg.skipped_update_version || null;
  state.installMode = cfg.install_mode || state.installMode;
  state.updatePresets = Array.isArray(cfg.presets) ? cfg.presets : [];
  return cfg;
}

export async function doSaveUpdateSettings(autoCheckUpdates, updateMirror, customUpdateMirror) {
  const cfg = await invoke('save_update_settings', {
    autoCheckUpdates: !!autoCheckUpdates,
    updateMirror: String(updateMirror || 'auto'),
    customUpdateMirror: String(customUpdateMirror || ''),
  });
  state.autoCheckUpdates = cfg.auto_check_updates !== false;
  state.updateMirror = cfg.update_mirror || 'auto';
  state.customUpdateMirror = cfg.custom_update_mirror || '';
  state.skippedUpdateVersion = cfg.skipped_update_version || null;
  state.updatePresets = Array.isArray(cfg.presets) ? cfg.presets : state.updatePresets;
  return cfg;
}

export async function doCheckForUpdate(mirrorOverride = null, customMirrorOverride = null) {
  if (state.updateChecking || state.updateDownloading) return null;
  const seq = ++state.updateCheckSeq;
  state.updateChecking = true;
  try {
    const res = await invoke('check_for_update', {
      mirrorOverride,
      customMirrorOverride,
    });
    if (seq === state.updateCheckSeq) {
      state.updateInfo = res;
      renderCommandBar();
      renderStatus();
    }
    return res;
  } finally {
    state.updateChecking = false;
  }
}

export async function doTestUpdateMirrors(customMirror = null) {
  if (state.mirrorProbing || state.updateDownloading) return null;
  state.mirrorProbing = true;
  try {
    const report = await invoke('test_update_mirrors', {
      customMirror: customMirror && customMirror.trim() ? customMirror.trim() : null,
    });
    const map = {};
    for (const r of (report && report.results) || []) {
      map[r.id] = r;
    }
    state.updateProbeResults = map;
    state.updateRecommendedMirror = (report && report.recommended_id) || null;
    return report;
  } finally {
    state.mirrorProbing = false;
  }
}

export async function doInstallUpdate() {
  if (state.updateDownloading || state.updateRestarting) return null;
  state.updateDownloading = true;
  state.updateCancelling = false;
  state.updateRestarting = false;
  state.updateProgress = {
    phase: 'connecting',
    downloaded_bytes: 0,
    total_bytes: (state.updateInfo && state.updateInfo.asset_size) || 0,
    speed_bps: 0,
    mirror_id: (state.updateInfo && state.updateInfo.active_mirror_id) || state.updateMirror,
    mirror_name: (state.updateInfo && state.updateInfo.active_mirror_name) || '',
  };
  renderModal();
  try {
    const out = await invoke('download_and_install_update');
    if (out && out.restarting) {
      state.updateRestarting = true;
      state.updateProgress = {
        phase: 'installing',
        downloaded_bytes: (state.updateProgress && state.updateProgress.total_bytes) || 1,
        total_bytes: (state.updateProgress && state.updateProgress.total_bytes) || 1,
        speed_bps: 0,
        mirror_id: state.updateMirror,
        mirror_name: out.mirror_name || '',
      };
    }
    return out;
  } catch (e) {
    const err = parseErr(e);
    if (err.code !== 'CANCELLED') {
      setStatus(err.message, 'error');
    }
    throw e;
  } finally {
    if (!state.updateRestarting) {
      state.updateDownloading = false;
      state.updateCancelling = false;
      state.updateProgress = null;
      if (state.modal && state.modal.type === 'settings') {
        renderModal();
      }
    }
  }
}

export function doCancelUpdateDownload() {
  if (!state.updateDownloading || state.updateRestarting || state.updateCancelling) return;
  state.updateCancelling = true;
  const cancelBtn = document.getElementById('set-upd-cancel');
  if (cancelBtn) {
    cancelBtn.disabled = true;
    cancelBtn.textContent = t('update.cancellingBtn');
  }
  invoke('cancel_update_download').catch(() => {});
}

export async function doSkipUpdateVersion(version) {
  await invoke('skip_update_version', { version: version || null });
  state.skippedUpdateVersion = version || null;
  if (state.updateInfo) {
    state.updateInfo = {
      ...state.updateInfo,
      is_skipped: !!(version && state.updateInfo.latest_version === version),
    };
  }
  renderCommandBar();
  renderStatus();
}

export function openReleasePage(url = null) {
  invoke('open_release_url', { url: url || null }).catch((e) => {
    setStatus(parseErr(e).message, 'error');
  });
}

export async function openSettingsModal(initialTab = 'general') {
  if (state.updateDownloading || state.updateRestarting) {
    if (state.modal && state.modal.type === 'settings') {
      state.modal.tab = 'updates';
      renderModal();
      return;
    }
  }
  const validTab = initialTab === 'shell' && state.supportsShellIntegration
    ? 'shell'
    : (initialTab === 'passwords' || initialTab === 'updates' ? initialTab : 'general');
  const m = {
    type: 'settings',
    tab: validTab,
    shellEnabled: !!state.previewPaneEnabled,
    draftMenu: { ...DEFAULT_SHELL_MENU, ...(state.shellMenu || {}) },
    dirty: false,
    saving: false,
    savedPasswords: null,
    loadingPasswords: false,
    newPwInput: '',
    newPwHint: '',
    revealedSecrets: {},
    mirrorDraft: state.updateMirror || 'auto',
    customMirrorDraft: state.customUpdateMirror || '',
    customMirrorDirty: false,
    okMsg: null,
    errorMsg: null,
  };
  state.modal = m;
  renderModal();
  if (validTab === 'passwords') {
    m.loadingPasswords = true;
    renderModal();
    try {
      const list = await invoke('list_saved_passwords');
      m.savedPasswords = Array.isArray(list) ? list : [];
      state.savedPasswordCount = m.savedPasswords.length;
    } catch (e) {
      m.errorMsg = parseErr(e).message;
    } finally {
      m.loadingPasswords = false;
      if (state.modal === m) renderModal();
    }
  } else if (validTab === 'updates') {
    try {
      await loadUpdateSettings();
      if (state.modal === m) {
        if (!m.customMirrorDirty) {
          m.mirrorDraft = state.updateMirror || 'auto';
          m.customMirrorDraft = state.customUpdateMirror || '';
        }
        renderModal();
      }
    } catch (e) {
      if (state.modal === m) {
        m.errorMsg = parseErr(e).message;
        renderModal();
      }
    }
  }
}

export async function openInfoModal() {
  if (!state.archive) return;
  try {
    const info = await invoke('get_archive_info');
    state.modal = { type: 'info', info };
    renderModal();
  } catch (e) {
    setStatus(parseErr(e).message, 'error');
  }
}

export async function openHistoryModal() {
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

export async function refreshPackScopeCandidates(m) {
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

export async function openPackModal(initialInputs = [], opts = {}) {
  const m = {
    type: 'pack',
    inputs: [...initialInputs],
    outputPath: '',
    tier: 'balanced',
    splitPreset: '',
    splitCustom: '',
    enableEncrypt: false,
    encMode: 'stealth', // 'stealth' | 'content' | 'multi'
    zipEncMode: 'zipcrypto', // 'zipcrypto' | 'aes256'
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

export async function doMountDrive(driveLetter = null) {
  if (!state.archive || state.archive.kind !== 'mizar' || state.busy) return;
  if (isArchiveLocked()) {
    promptUnlockThen(t('pw.errOpen'), () => doMountDrive(driveLetter));
    return;
  }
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
    if (err.code === 'PASSWORD_REQUIRED' || err.code === 'WRONG_PASSWORD') {
      promptUnlockThen(t('pw.errOpen'), () => doMountDrive(driveLetter));
    } else if (state.modal && state.modal.type === 'mount_pick') {
      state.modal.errorMsg = err.message;
    }
    setStatus(t('status.mountFailed', { msg: err.message }), 'error');
  } finally {
    state.busy = false;
    renderAll();
  }
}

export async function doUnmountDrive() {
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

export async function doOpenMountedDrive() {
  if (!state.mountedDrive) return;
  try {
    await invoke('open_drive_in_explorer');
  } catch (e) {
    setStatus(t('status.openDriveFailed', { msg: parseErr(e).message }), 'error');
  }
}

export async function doMergeVolumes(explicitPartPath = null) {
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

export function openMultiSearchModal() {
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

export async function openKeysModal() {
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

export function openSplitModal() {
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

export async function openMountPickModal() {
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

export function openRemoteModal(initialUrl = '', errorMsg = null) {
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

export function openPasswordModal(opts) {
  state.modal = {
    type: 'password',
    mode: opts.mode || 'open',
    title: opts.title || t('pw.titleDefault'),
    hint: opts.hint || null,
    targetPath: opts.targetPath || '',
    toSubfolder: !!opts.toSubfolder,
    extractMode: opts.extractMode || null,
    destDir: opts.destDir || null,
    outputPath: opts.outputPath || null,
    targetFormat: opts.targetFormat || null,
    overwrite: !!opts.overwrite,
    preservePassword: opts.preservePassword !== false,
    autoClose: !!opts.autoClose,
    password: '',
    rememberPassword: !!(state.rememberPasswords && state.supportsSecretStorage),
    showPassword: false,
    errorMsg: opts.errorMsg || null,
    onUnlocked: typeof opts.onUnlocked === 'function' ? opts.onUnlocked : null,
  };
  if (state.compactMode) {
    applyCompactMode(true, 460, 295);
  }
  renderModal();
  setTimeout(() => {
    const el = document.getElementById('pw-input');
    if (el) el.focus();
  }, 20);
}

export function openExtractToModal(archive, defaultDir, folderName) {
  state.modal = {
    type: 'extract_to',
    archive: archive || '',
    destDir: defaultDir || '',
    folderName: folderName || 'extracted',
    extractMode: 'smart', // 'smart' | 'subfolder' | 'here'
    toSubfolder: true,
    overwrite: false,
    errorMsg: null,
  };
  if (state.compactMode) {
    applyCompactMode(true, 510, 465);
  }
  renderModal();
  setTimeout(() => {
    document.getElementById('et-dest')?.focus();
  }, 20);
}

export function openPackToModal(paths, defaultDir, defaultName) {
  state.modal = {
    type: 'pack_to',
    paths: Array.isArray(paths) ? paths : [],
    destDir: defaultDir || '',
    fileName: defaultName || 'archive',
    format: 'balanced', // 'balanced' | 'fast' | 'extreme' | 'zip' | '7z' | 'targz'
    enableEncrypt: false,
    zipEncMode: 'zipcrypto', // 'zipcrypto' | 'aes256'
    password: '',
    passwordConfirm: '',
    errorMsg: null,
  };
  if (state.compactMode) {
    applyCompactMode(true, 530, 520);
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


export function openConvertCurrentArchive() {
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

export function openConvertToModal(archive, defaultDir, defaultName, sourceFormat, sourceEncrypted = false, autoClose = true) {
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

export function showProgressModal(title) {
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

export function hideProgressModal() {
  state.progress = null;
  renderModal();
}


export function openDocs(section = '') {
  const loc = (i18n.currentLocale?.() || 'en').toLowerCase();
  const isZh = loc.startsWith('zh');
  const clean = String(section || '').replace(/^\/+/, '');
  const subpath = isZh ? clean : (clean ? `en/${clean}` : 'en/');
  invoke('open_docs_url', { subpath }).catch((e) => {
    setStatus(parseErr(e).message, 'error');
  });
}

