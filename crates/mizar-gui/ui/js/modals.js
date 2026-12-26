/* Mizar GUI — modals.js */
import { applyCompactMode, calcSavedPct, esc, formatBytes, formatEncryption, formatTier, invoke, parseErr, recordRecent, state, syncWindowTitle, t } from './state.js';
import { IC, fileIcon } from './icons.js';
import { doCompactArchive, doConvertArchiveTo, doConvertLegacy, doExtractSingle, doMountDrive, doOpenArchive, doOpenNative, doOpenRemote, doPreviewImage, doPreviewText, doQuickExtract, hideProgressModal, openDocs, openPasswordModal, showProgressModal } from './actions.js';
import { highlightSnippet, renderAll, setStatus } from './workspace.js';
import { renderConvertToModal, renderExtractToModal, renderPackModal, renderPackToModal } from './modals_pack.js';
import { renderSettingsModal } from './modals_settings.js';

/* ---------------- Rendering: Modals ---------------- */

export function renderModal() {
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
  else if (m.type === 'settings') renderSettingsModal(backdrop, m);
  else if (m.type === 'security_alert') renderSecurityAlertModal(backdrop, m);
}

export function renderSecurityAlertModal(backdrop, m) {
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


export function renderRemoteModal(backdrop, m) {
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

export function renderPasswordModal(backdrop, m) {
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
        ${m.mode !== 'open_remote' && state.supportsSecretStorage ? `
          <label class="check-line" style="color:var(--text-secondary)">
            <input type="checkbox" id="pw-remember" ${m.rememberPassword ? 'checked' : ''} />
            <span>${esc(t('pw.rememberLabel'))}</span>
          </label>
        ` : ''}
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
  const submit = async () => {
    if (state.busy) return;
    if (!m.password) { m.errorMsg = t('pw.errEmpty'); renderModal(); return; }
    const pw = m.password;
    const rem = !!m.rememberPassword;
    const afterUnlock = m.onUnlocked;
    if (m.mode === 'quick_extract') {
      doQuickExtract(m.targetPath, m.toSubfolder, pw, !!m.autoClose, m.destDir, !!m.overwrite, m.extractMode || null, rem);
    } else if (m.mode === 'convert_to') {
      doConvertArchiveTo(m.targetPath, m.outputPath, m.targetFormat, pw, !!m.overwrite, !!m.autoClose, m.preservePassword !== false, rem);
    } else if (m.mode === 'quick_convert') {
      doConvertLegacy(m.targetFormat || 'balanced', m.targetPath || null, !!m.autoClose, pw);
    } else if (m.mode === 'open_remote') {
      const ok = await doOpenRemote({
        url: m.targetPath,
        password: pw,
        reuseSessionAuth: true,
        onUnlocked: afterUnlock,
      });
      if (ok && typeof afterUnlock === 'function') {
        await afterUnlock();
      }
    } else {
      const ok = await doOpenArchive(m.targetPath, pw, rem, { onUnlocked: afterUnlock });
      if (ok && typeof afterUnlock === 'function') {
        await afterUnlock();
      }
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
  backdrop.querySelector('#pw-remember')?.addEventListener('change', (ev) => {
    m.rememberPassword = ev.target.checked;
  });
  const inp = backdrop.querySelector('#pw-input');
  inp?.addEventListener('input', (ev) => { m.password = ev.target.value; });
  inp?.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') submit(); });
  backdrop.querySelector('#pw-submit')?.addEventListener('click', submit);
}


export function renderTextPreviewModal(backdrop, m) {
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

export function renderImagePreviewModal(backdrop, m) {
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

export function renderHistoryModal(backdrop, m) {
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

  backdrop.querySelector('#hist-compact')?.addEventListener('click', () => {
    doCompactArchive();
  });
}

export function renderInfoModal(backdrop, m) {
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
          ${info.comment ? `<div class="info-k">${esc(t('info.comment'))}</div><div class="info-v" style="white-space:pre-wrap">${esc(info.comment)}</div>` : ''}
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

export function renderMultiSearchModal(backdrop, m) {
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
                  <div class="cell-snippet mono" title="${esc(h.line_text)}">${highlightSnippet(h.line_text, rep.query, m.regex, m.icase, h.match_spans)}</div>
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
      let matchedPw = false;
      if (pws.length > 0) {
        for (const candidate of [...pws, null]) {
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
            syncWindowTitle();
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

export function renderKeysModal(backdrop, m) {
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

export function renderSplitModal(backdrop, m) {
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

export function renderMountPickModal(backdrop, m) {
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

