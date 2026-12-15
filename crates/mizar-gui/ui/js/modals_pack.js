/* Mizar GUI — modals_pack.js */
import { applyCompactMode, buildPackToOutputPath, esc, formatBytes, invoke, joinWinPath, packFormatExt, parseErr, state, t } from './state.js';
import { IC, fileIcon } from './icons.js';
import { closeAppAfterQuickAction, doConvertArchiveTo, doOpenArchive, doQuickExtract, hideProgressModal, openDocs, openPackModal, openSecurityAlertModal, refreshPackScopeCandidates, showProgressModal } from './actions.js';
import { renderAll, setStatus } from './workspace.js';
import { renderModal } from './modals.js';

export function renderPackModal(backdrop, m) {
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


export function renderExtractToModal(backdrop, m) {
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

export function renderPackToModal(backdrop, m) {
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

export function renderConvertToModal(backdrop, m) {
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

