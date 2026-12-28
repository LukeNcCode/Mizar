/* Mizar GUI — workspace.js */
import { DEFAULT_VISIBLE_COLS, RECENT_KEY, buildDirHierarchy, calcSavedPct, computeDirTree, computeVisibleRows, ensureAncestorsExpanded, esc, formatBytes, formatChecksumShort, formatCompressedSize, formatDateTime, formatEncryption, formatExactBytes, formatFileKind, formatRatioPct, formatTier, formatUnixDateTime, getChecksumFull, i18n, invoke, parseErr, rowKey, saveVisibleCols, state, t } from './state.js';
import { IC, fileIcon } from './icons.js';
import { activateRow, doAppend, doConvertLegacy, doDragOutRows, doExtract, doExtractSingle, doMergeVolumes, doMountDrive, doOpenArchive, doOpenMountedDrive, doOpenNative, doOpenRemote, doPickAndOpen, doPreviewImage, doPreviewText, doRemoveSelected, doSearch, doUnmountDrive, doVerify, openConvertCurrentArchive, openDocs, openHistoryModal, openInfoModal, openKeysModal, openMountPickModal, openMultiSearchModal, openPackModal, openPasswordModal, openRemoteModal, openSettingsModal, openSplitModal } from './actions.js';
import { renderModal } from './modals.js';

export function setStatus(text, kind = 'normal', isReady = false) {
  state.statusText = text;
  state.statusKind = kind;
  state.statusIsReady = !!isReady;
  renderStatus();
}


/* ---------------- Rendering: Command Bar ---------------- */

export function renderCommandBar() {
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

  const showUpdatePill = !!(
    !state.compactMode &&
    state.updateInfo &&
    state.updateInfo.has_update &&
    !state.updateInfo.is_skipped
  );
  const updatePillHtml = showUpdatePill
    ? `<button class="update-pill" id="cmd-update-pill" title="${esc(t('update.pillTip', { version: state.updateInfo.latest_version }))}">
        <span class="ic">${IC.update(13)}</span>
        <span class="mono">v${esc(state.updateInfo.latest_version)}</span>
      </button>`
    : '';

  if (!hasArc) {
    el.innerHTML = `
      <div class="tb-left"></div>
      <div class="tb-right">
        ${updatePillHtml}
        <button class="btn-ghost btn-icon" id="cmd-docs" title="${esc(t('cmd.docsTip'))}">
          <span class="ic">${IC.book(15)}</span>
        </button>
        <button class="btn-ghost" id="cmd-settings" title="${esc(t('cmd.settingsTip'))}">
          <span class="ic">${IC.settings(15)}</span>
          <span>${esc(t('cmd.settings'))}</span>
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
        ${updatePillHtml}
        <button class="btn-ghost btn-icon" id="cmd-docs" title="${esc(t('cmd.docsTip'))}">
          <span class="ic">${IC.book(15)}</span>
        </button>
        <button class="btn-ghost" id="cmd-settings" title="${esc(t('cmd.settingsTip'))}">
          <span class="ic">${IC.settings(15)}</span>
          <span>${esc(t('cmd.settings'))}</span>
        </button>
      </div>
    `;
  }

  const bind = (id, fn) => {
    const b = document.getElementById(id);
    if (b) b.addEventListener('click', fn);
  };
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
  bind('cmd-docs', () => openDocs(''));
  bind('cmd-settings', () => openSettingsModal('general'));
  bind('cmd-update-pill', () => openSettingsModal('updates'));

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

export function renderNavBar() {
  renderCommandBar();
}

export function enterDir(dir) {
  state.curDir = dir;
  ensureAncestorsExpanded(dir);
  state.selected.clear();
  state.focusedKey = null;
  state.searchReport = null;
  renderCommandBar();
  renderWorkspace();
}

export function goUpDir() {
  if (!state.curDir) return;
  const parts = state.curDir.split('/').filter(Boolean);
  parts.pop();
  enterDir(parts.join('/'));
}

export function clearSearch() {
  state.searchQuery = '';
  state.searchReport = null;
  renderNavBar();
  renderWorkspace();
}

/* ---------------- Rendering: Main Workspace ---------------- */

export function renderWorkspace() {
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

export function refreshInspector() {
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

export function renderWelcomeHtml() {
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

export function bindWelcomeEvents(ws) {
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

export function renderSidebarHtml() {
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

export function resolveInspectorRow() {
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

export function renderInspectorHtml() {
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
      const folderRatio = formatRatioPct(row.totalSize, row.totalCompressed);
      const folderPackedText = row.totalCompressed != null
        ? `${row.hasSolid ? '~' : ''}${formatBytes(row.totalCompressed)}${folderRatio ? ` (${folderRatio})` : ''}`
        : '—';
      const folderPackedTip = row.totalCompressed == null
        ? t('inspector.packedUnknownTip')
        : `${formatExactBytes(row.totalCompressed)}${row.hasSolid ? ` · ${t('inspector.solidEstTip')}` : ''}`;
      const folderMtimeText = formatUnixDateTime(row.latestMtime, true);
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
          <div class="insp-meta-list">
            <div class="insp-meta-row">
              <span class="insp-meta-k">${esc(t('inspector.rawSize'))}</span>
              <span class="insp-meta-v mono" title="${esc(formatExactBytes(row.totalSize))}">${esc(formatBytes(row.totalSize))}</span>
            </div>
            <div class="insp-meta-row">
              <span class="insp-meta-k">${esc(t('inspector.packedSize'))}</span>
              <span class="insp-meta-v mono ${row.totalCompressed == null ? 'muted' : ''}" title="${esc(folderPackedTip)}">${esc(folderPackedText)}</span>
            </div>
            <div class="insp-meta-row">
              <span class="insp-meta-k">${esc(t('inspector.mtime'))}</span>
              <span class="insp-meta-v mono ${folderMtimeText === '—' ? 'muted' : ''}">${esc(folderMtimeText)}</span>
            </div>
          </div>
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
      const ratio = formatRatioPct(e.size, e.compressed_size);
      const packedText = e.compressed_size != null
        ? `${formatCompressedSize(e)}${ratio ? ` (${ratio})` : ''}`
        : '—';
      const packedTip = e.compressed_size == null
        ? t('inspector.packedUnknownTip')
        : `${formatExactBytes(e.compressed_size)}${e.compressed_is_solid ? ` · ${t('inspector.solidEstTip')}` : ''}`;
      const mtimeText = formatDateTime(e, true);
      const fullHash = getChecksumFull(e);
      const hashAlgo = e.checksum_algo || t('inspector.crc');
      const shortHash = formatChecksumShort(e);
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
          <div class="insp-meta-list">
            <div class="insp-meta-row">
              <span class="insp-meta-k">${esc(t('inspector.rawSize'))}</span>
              <span class="insp-meta-v mono" title="${esc(formatExactBytes(e.size))}">${esc(formatBytes(e.size))}</span>
            </div>
            <div class="insp-meta-row">
              <span class="insp-meta-k">${esc(t('inspector.packedSize'))}</span>
              <span class="insp-meta-v mono ${e.compressed_size == null ? 'muted' : ''}" title="${esc(packedTip)}">${esc(packedText)}</span>
            </div>
            <div class="insp-meta-row">
              <span class="insp-meta-k">${esc(t('inspector.mtime'))}</span>
              <span class="insp-meta-v mono ${mtimeText === '—' ? 'muted' : ''}">${esc(mtimeText)}</span>
            </div>
            <div class="insp-meta-row">
              <span class="insp-meta-k">${esc(hashAlgo)}</span>
              ${fullHash
                ? `<button type="button" class="kv-copy-btn mono" id="insp-copy-checksum" data-copy="${esc(fullHash)}" data-algo="${esc(hashAlgo)}" title="${esc(t('inspector.copyChecksumTip', { value: fullHash }))}"><span>${esc(shortHash)}</span>${IC.copy(11)}</button>`
                : `<span class="insp-meta-v mono muted">—</span>`
              }
            </div>
            <div class="insp-meta-row ${e.comment ? 'stack' : ''}">
              <span class="insp-meta-k">${esc(t('inspector.comment'))}</span>
              <span class="insp-meta-v ${e.comment ? 'wrap' : 'muted'}">${esc(e.comment || '—')}</span>
            </div>
            <div class="insp-meta-row ${e.extra_info ? 'stack' : ''}">
              <span class="insp-meta-k">${esc(t('inspector.extraInfo'))}</span>
              <span class="insp-meta-v ${e.extra_info ? 'wrap' : 'muted'}">${esc(e.extra_info || '—')}</span>
            </div>
          </div>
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
      ${arc.comment ? `
        <div class="insp-arc-comment">
          <div class="kv-k">${esc(t('inspector.archiveComment'))}</div>
          <div class="insp-arc-comment-body">${esc(arc.comment)}</div>
        </div>
      ` : ''}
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
    </aside>
  `;
}

export function bindInspectorEvents(el) {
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
  el.querySelector('#insp-copy-checksum')?.addEventListener('click', async (ev) => {
    const btn = ev.currentTarget;
    const val = btn.dataset.copy || '';
    const algo = btn.dataset.algo || 'CRC';
    if (!val) return;
    let ok = false;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(val);
        ok = true;
      }
    } catch {}
    if (!ok) {
      try {
        const ta = document.createElement('textarea');
        ta.value = val;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        ok = document.execCommand('copy');
        document.body.removeChild(ta);
      } catch {}
    }
    if (ok) {
      const displayVal = val.length > 16 ? `${val.slice(0, 16)}…` : val;
      setStatus(t('status.copiedChecksum', { algo, value: displayVal }), 'success');
    }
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
}

export function highlightSnippet(text, query, regexMode, icase, matchSpans = null) {
  let raw = String(text || '').slice(0, 180);
  if (raw.length > 0) {
    const lastCode = raw.charCodeAt(raw.length - 1);
    if (lastCode >= 0xD800 && lastCode <= 0xDBFF) {
      raw = raw.slice(0, -1);
    }
  }
  if (Array.isArray(matchSpans) && matchSpans.length > 0) {
    let out = '';
    let last = 0;
    for (const pair of matchSpans) {
      if (!Array.isArray(pair) || pair.length < 2) continue;
      const start = Math.max(last, Math.min(raw.length, Number(pair[0]) || 0));
      const end = Math.max(start, Math.min(raw.length, Number(pair[1]) || 0));
      if (start >= raw.length) break;
      if (end <= start) continue;
      out += esc(raw.slice(last, start));
      out += `<mark>${esc(raw.slice(start, end))}</mark>`;
      last = end;
    }
    out += esc(raw.slice(last));
    return out;
  }
  if (!query || regexMode) return esc(raw);
  // Safe O(N) literal fallback without JS RegExp backtracking
  const hay = icase ? raw.toLowerCase() : raw;
  const needle = icase ? String(query).toLowerCase() : String(query);
  if (!needle || hay.length !== raw.length) return esc(raw);
  let out = '';
  let last = 0;
  let guard = 0;
  while (last < raw.length && guard < 20) {
    const pos = hay.indexOf(needle, last);
    if (pos < 0) break;
    guard++;
    out += esc(raw.slice(last, pos));
    out += `<mark>${esc(raw.slice(pos, pos + needle.length))}</mark>`;
    last = pos + needle.length;
  }
  out += esc(raw.slice(last));
  return out;
}

export function renderRemoteBannerHtml(arc) {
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

export function renderMountedBannerHtml() {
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

export function renderVolumeBannerHtml(arc) {
  if (!arc || (arc.volume_count || 1) <= 1) return '';
  return `
    <div class="banner-bar">
      <span>${esc(t('banner.volume', { count: arc.volume_count }))}</span>
      <button class="banner-link" id="btn-banner-merge-vol">${esc(t('banner.mergeVol'))}</button>
    </div>
  `;
}

export function renderSearchResultsHtml() {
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
          <div class="cell-snippet mono" title="${esc(h.line_text)}">${highlightSnippet(h.line_text, rep.query, state.searchRegex, state.searchIcase, h.match_spans)}</div>
          <div class="cell-actions">
            <button class="row-act" data-hit-open="${i}">${esc(h.is_native_doc ? t('search.openNative') : t('common.preview'))}</button>
            <button class="row-act muted" data-hit-extract="${i}">${esc(t('common.extract'))}</button>
          </div>
        </div>
      `).join('')}
    </div>
  `;
}

const TABLE_COLUMNS = [
  { id: 'size', labelKey: 'table.rawSize', width: '96px', minPx: 96, align: 'right' },
  { id: 'compressed', labelKey: 'table.packedSize', width: '104px', minPx: 104, align: 'right' },
  { id: 'mtime', labelKey: 'table.mtime', width: '134px', minPx: 134, align: 'left' },
  { id: 'type', labelKey: 'table.type', width: '68px', minPx: 68, align: 'left' },
  { id: 'crc', labelKey: 'table.crc', width: '116px', minPx: 116, align: 'left' },
  { id: 'comment', labelKey: 'table.comment', width: 'minmax(124px, 0.45fr)', minPx: 124, align: 'left' },
  { id: 'extra', labelKey: 'table.extraInfo', width: 'minmax(136px, 0.55fr)', minPx: 136, align: 'left' },
];

export function renderFileTableHtml() {
  const arc = state.archive;
  const rows = computeVisibleRows();
  const isMizar = arc.kind === 'mizar';

  let bannerHtml = renderMountedBannerHtml() + renderRemoteBannerHtml(arc) + renderVolumeBannerHtml(arc);
  if (arc.is_encrypted && !arc.is_unlocked) {
    bannerHtml += `
      <div class="banner-bar warn">
        <span>${esc(t('banner.lockedArchive'))}</span>
        <div class="banner-actions">
          <button class="banner-link" id="btn-banner-unlock">${esc(t('banner.unlockNow'))}</button>
        </div>
      </div>
    `;
  }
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

  const activeCols = TABLE_COLUMNS.filter((c) => !!state.visibleCols[c.id]);
  const gridCols = `28px minmax(186px, 1fr) ${activeCols.map((c) => c.width).join(' ')} 28px`;
  const minWidthPx = 28 + 186 + activeCols.reduce((sum, c) => sum + c.minPx, 0) + 28 + 32;

  const renderFolderCell = (col, r) => {
    if (col.id === 'size') {
      const tip = `${t('table.folderItems', { count: r.itemCount })} · ${formatExactBytes(r.totalSize)}`;
      return `<div class="cell-num mono" title="${esc(tip)}">${esc(formatBytes(r.totalSize))}</div>`;
    }
    if (col.id === 'compressed') {
      if (r.totalCompressed == null) {
        return `<div class="cell-num mono muted" title="${esc(t('inspector.packedUnknownTip'))}">—</div>`;
      }
      const ratio = formatRatioPct(r.totalSize, r.totalCompressed);
      const val = `${r.hasSolid ? '~' : ''}${formatBytes(r.totalCompressed)}`;
      const tip = `${formatExactBytes(r.totalCompressed)}${ratio ? ` (${ratio})` : ''}${r.hasSolid ? ` · ${t('inspector.solidEstTip')}` : ''}`;
      return `<div class="cell-num mono" title="${esc(tip)}">${esc(val)}</div>`;
    }
    if (col.id === 'mtime') {
      const txt = formatUnixDateTime(r.latestMtime, false);
      const tip = formatUnixDateTime(r.latestMtime, true);
      return `<div class="cell-date mono ${txt === '—' ? 'muted' : ''}" title="${esc(tip === '—' ? '' : tip)}">${esc(txt)}</div>`;
    }
    if (col.id === 'type') {
      return `<div class="cell-type" title="${esc(formatFileKind('folder'))}">${esc(t('table.folderItems', { count: r.itemCount }))}</div>`;
    }
    if (col.id === 'crc') return `<div class="cell-crc mono muted">—</div>`;
    return `<div class="cell-meta muted">—</div>`;
  };

  const renderFileCell = (col, e) => {
    if (col.id === 'size') {
      return `<div class="cell-num mono" title="${esc(formatExactBytes(e.size))}">${esc(formatBytes(e.size))}</div>`;
    }
    if (col.id === 'compressed') {
      if (e.compressed_size == null) {
        return `<div class="cell-num mono muted" title="${esc(t('inspector.packedUnknownTip'))}">—</div>`;
      }
      const ratio = formatRatioPct(e.size, e.compressed_size);
      const tip = `${formatExactBytes(e.compressed_size)}${ratio ? ` (${ratio})` : ''}${e.compressed_is_solid ? ` · ${t('inspector.solidEstTip')}` : ''}`;
      return `<div class="cell-num mono" title="${esc(tip)}">${esc(formatCompressedSize(e))}</div>`;
    }
    if (col.id === 'mtime') {
      const txt = formatDateTime(e, false);
      const tip = formatDateTime(e, true);
      return `<div class="cell-date mono ${txt === '—' ? 'muted' : ''}" title="${esc(tip === '—' ? '' : tip)}">${esc(txt)}</div>`;
    }
    if (col.id === 'type') {
      return `<div class="cell-type">${esc(formatFileKind(e.file_kind))}</div>`;
    }
    if (col.id === 'crc') {
      const full = getChecksumFull(e);
      const shortVal = formatChecksumShort(e);
      const tip = full ? `${e.checksum_algo ? `${e.checksum_algo}: ` : ''}${full}` : '';
      return `<div class="cell-crc mono ${full ? '' : 'muted'}" title="${esc(tip)}">${esc(shortVal)}</div>`;
    }
    if (col.id === 'comment') {
      const val = e.comment || '';
      return `<div class="cell-meta ${val ? '' : 'muted'}" title="${esc(val)}">${esc(val || '—')}</div>`;
    }
    if (col.id === 'extra') {
      const val = e.extra_info || '';
      return `<div class="cell-meta ${val ? '' : 'muted'}" title="${esc(val)}">${esc(val || '—')}</div>`;
    }
    return `<div class="cell-meta muted">—</div>`;
  };

  return `
    ${bannerHtml}
    <div class="table-x-wrap">
      <div class="table-x-inner" style="--browse-cols:${gridCols};min-width:${minWidthPx}px">
        <div class="table-header browse-grid" id="file-table-header">
          <div>
            <button class="chk-btn ${allChecked ? 'checked' : ''}" id="chk-all" title="${esc(t('table.selectAllTip'))}">${allChecked ? IC.check() : ''}</button>
          </div>
          <div>
            <button class="th-sort ${state.sortBy === 'name' ? 'active' : ''}" data-sort="name">${esc(t('table.name'))}${sortArrow('name')}</button>
          </div>
          ${activeCols.map((col) => col.align === 'right'
            ? `<div class="th-right"><button class="th-sort right ${state.sortBy === col.id ? 'active' : ''}" data-sort="${col.id}">${esc(t(col.labelKey))}${sortArrow(col.id)}</button></div>`
            : `<div class="th-left"><button class="th-sort ${state.sortBy === col.id ? 'active' : ''}" data-sort="${col.id}">${esc(t(col.labelKey))}${sortArrow(col.id)}</button></div>`
          ).join('')}
          <div class="th-cols-cell">
            <button class="th-cols-btn" id="btn-table-cols" title="${esc(t('table.colsTip'))}">${IC.columns(13)}</button>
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
                  ${activeCols.map((col) => renderFolderCell(col, r)).join('')}
                  <div></div>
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
                ${activeCols.map((col) => renderFileCell(col, e)).join('')}
                <div></div>
              </div>
            `;
          }).join('')}
        </div>
      </div>
    </div>
  `;
}

export function rerenderSidebarPreservingScroll() {
  const scrollEl = document.getElementById('tree-scroll');
  const savedTop = scrollEl ? scrollEl.scrollTop : 0;
  renderWorkspace();
  const nextScroll = document.getElementById('tree-scroll');
  if (nextScroll) nextScroll.scrollTop = savedTop;
}

export function bindWorkspaceEvents(ws) {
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
  ws.querySelector('#btn-banner-unlock')?.addEventListener('click', () => {
    if (!state.archive) return;
    openPasswordModal({
      mode: state.archive.is_remote ? 'open_remote' : 'open',
      targetPath: state.archive.path,
      errorMsg: null,
    });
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
        state.sortDir = (col === 'size' || col === 'compressed' || col === 'mtime') ? 'desc' : 'asc';
      }
      renderWorkspace();
    });
  });

  ws.querySelector('#btn-table-cols')?.addEventListener('click', (ev) => {
    ev.stopPropagation();
    const menu = document.getElementById('context-menu');
    if (menu && !menu.classList.contains('hidden') && menu.dataset.owner === 'cols') {
      hideContextMenu();
    } else {
      const r = ev.currentTarget.getBoundingClientRect();
      showColumnPickerMenu(r.right - 200, r.bottom + 4);
    }
  });

  ws.querySelector('#file-table-header')?.addEventListener('contextmenu', (ev) => {
    ev.preventDefault();
    ev.stopPropagation();
    showColumnPickerMenu(ev.clientX, ev.clientY);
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
      if (
        !state.supportsDragOut ||
        ev.button !== 0 ||
        ev.shiftKey ||
        ev.ctrlKey ||
        ev.metaKey ||
        ev.target.closest('button')
      ) return;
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

export function hideContextMenu() {
  const menu = document.getElementById('context-menu');
  menu.classList.add('hidden');
  delete menu.dataset.owner;
}

export function showMenuAt(x, y, items, owner = '') {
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

export function showColumnPickerMenu(x, y) {
  const blank = '<span style="display:inline-block;width:12px"></span>';
  const items = TABLE_COLUMNS.map((col) => ({
    label: t(col.labelKey),
    icon: state.visibleCols[col.id] ? IC.check() : blank,
    action: () => {
      state.visibleCols[col.id] = !state.visibleCols[col.id];
      if (!state.visibleCols[col.id] && state.sortBy === col.id) {
        state.sortBy = 'name';
        state.sortDir = 'asc';
      }
      saveVisibleCols();
      renderWorkspace();
    },
  }));
  items.push({ sep: true });
  items.push({
    label: t('table.showAllCols'),
    icon: IC.columns(13),
    action: () => {
      for (const col of TABLE_COLUMNS) state.visibleCols[col.id] = true;
      saveVisibleCols();
      renderWorkspace();
    },
  });
  items.push({
    label: t('table.resetCols'),
    icon: IC.convert(13),
    action: () => {
      state.visibleCols = { ...DEFAULT_VISIBLE_COLS };
      if (state.sortBy !== 'name' && !state.visibleCols[state.sortBy]) {
        state.sortBy = 'name';
        state.sortDir = 'asc';
      }
      saveVisibleCols();
      renderWorkspace();
    },
  });
  showMenuAt(x, y, items, 'cols');
}

export function showAppendMenu(anchorBtn) {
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

export function showMountMenu(anchorBtn) {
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

export function showToolsMenu(anchorBtn) {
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

export function showLangMenu(anchorBtn) {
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

export function showRowContextMenu(x, y, r) {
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

export function renderStatus() {
  const left = document.getElementById('status-left');
  const right = document.getElementById('status-right');
  left.textContent = state.statusText || t('status.ready');
  left.className = 'status-left' + (state.statusKind === 'success' ? ' success' : state.statusKind === 'error' ? ' error' : '');

  const verBtn = state.compactMode
    ? `<span>Mizar v${esc(state.version)}</span>`
    : `<button type="button" class="status-ver-btn mono" id="status-ver-btn" title="${esc(t('update.checkNowTip'))}">Mizar v${esc(state.version)}${
        state.updateInfo && state.updateInfo.has_update && !state.updateInfo.is_skipped
          ? `<span class="status-upd-dot"></span>`
          : ''
      }</button>`;

  if (!state.archive) {
    right.innerHTML = verBtn;
    document.getElementById('status-ver-btn')?.addEventListener('click', () => openSettingsModal('updates'));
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
  parts.push(verBtn);
  right.innerHTML = parts.join('<span>·</span>');
  document.getElementById('status-ver-btn')?.addEventListener('click', () => openSettingsModal('updates'));
}


export function renderAll() {
  renderCommandBar();
  renderWorkspace();
  renderStatus();
  renderModal();
}

