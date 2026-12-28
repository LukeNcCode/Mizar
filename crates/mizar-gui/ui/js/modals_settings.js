/* Mizar GUI — modals_settings.js */
import { DEFAULT_SHELL_MENU, esc, formatBytes, formatUnixDateTime, i18n, invoke, parseErr, state, t } from './state.js';
import { IC } from './icons.js';
import { applyTheme, doApplyShellSettings, doCancelUpdateDownload, doCheckForUpdate, doInstallUpdate, doSaveGeneralPrefs, doSaveUpdateSettings, doSkipUpdateVersion, doTestUpdateMirrors, loadUpdateSettings, openReleasePage } from './actions.js';
import { setStatus } from './workspace.js';
import { renderModal } from './modals.js';

const PACK_MENU_ITEMS = [
  { key: 'pack_to', labelKey: 'settings.ctxPackTo' },
  { key: 'pack_fast', labelKey: 'settings.ctxPackFast' },
  { key: 'pack_balanced', labelKey: 'settings.ctxPackBal' },
  { key: 'pack_extreme', labelKey: 'settings.ctxPackExt' },
  { key: 'pack_zip', labelKey: 'settings.ctxPackZip' },
  { key: 'pack_7z', labelKey: 'settings.ctxPack7z' },
  { key: 'pack_targz', labelKey: 'settings.ctxPackTargz' },
  { key: 'pack_dialog', labelKey: 'settings.ctxPackDialog' },
];

const EXTRACT_MENU_ITEMS = [
  { key: 'extract_smart', labelKey: 'settings.ctxExtSmart' },
  { key: 'extract_here', labelKey: 'settings.ctxExtHere' },
  { key: 'extract_folder', labelKey: 'settings.ctxExtFolder' },
  { key: 'extract_to', labelKey: 'settings.ctxExtTo' },
  { key: 'convert_to', labelKey: 'settings.ctxConvTo' },
  { key: 'convert_mzb', labelKey: 'settings.ctxConvMzb' },
  { key: 'convert_mzx', labelKey: 'settings.ctxConvMzx' },
  { key: 'open_gui', labelKey: 'settings.ctxOpenGui' },
];

function formatMirrorDisplayName(id, fallbackName) {
  if (id === 'direct' || fallbackName === 'GitHub Direct') return t('update.mirrorDirectName');
  if (id === 'custom' || fallbackName === 'Custom Mirror') return t('update.mirrorCustomName');
  if (id === 'auto') return t('update.mirrorAutoName');
  return fallbackName || id || '';
}

function computeProgressView(prog) {
  const pct = prog.total_bytes > 0
    ? Math.min(100, Math.round((prog.downloaded_bytes / prog.total_bytes) * 100))
    : (prog.phase === 'verifying' || prog.phase === 'installing' ? 100 : 8);
  const mirrorLabel = formatMirrorDisplayName(prog.mirror_id, prog.mirror_name);
  const phaseTxt = prog.phase === 'connecting'
    ? t('update.phaseConnecting', { mirror: mirrorLabel })
    : prog.phase === 'verifying'
      ? t('update.phaseVerifying')
      : prog.phase === 'installing'
        ? t('update.phaseInstalling')
        : t('update.phaseDownloading', { mirror: mirrorLabel });
  const bytesTxt = prog.total_bytes > 0
    ? `${formatBytes(prog.downloaded_bytes)} / ${formatBytes(prog.total_bytes)} (${pct}%)`
    : formatBytes(prog.downloaded_bytes);
  const speedTxt = prog.speed_bps > 0 ? `${formatBytes(prog.speed_bps)}/s` : '';
  const statsTxt = speedTxt ? `${bytesTxt} · ${speedTxt}` : bytesTxt;
  const nonCancellable = prog.phase === 'verifying' || prog.phase === 'installing' || state.updateRestarting;
  return { pct, phaseTxt, statsTxt, nonCancellable };
}

/**
 * Incrementally patches the update download progress elements in-place without
 * tearing down the Settings modal DOM (preserves button clicks, focus, notes scroll,
 * and smooth CSS progress bar transitions at 80ms event frequency).
 */
export function patchUpdateProgressUI(prog) {
  const phaseEl = document.getElementById('upd-prog-phase');
  const statsEl = document.getElementById('upd-prog-stats');
  const fillEl = document.getElementById('upd-prog-fill');
  const trackEl = document.getElementById('upd-prog-track');
  if (!phaseEl || !statsEl || !fillEl || !trackEl) return false;

  const view = computeProgressView(prog);
  phaseEl.textContent = view.phaseTxt;
  statsEl.textContent = view.statsTxt;
  fillEl.style.width = `${view.pct}%`;
  trackEl.setAttribute('aria-valuenow', String(view.pct));

  const cancelBtn = document.getElementById('set-upd-cancel');
  if (cancelBtn) {
    cancelBtn.disabled = view.nonCancellable || state.updateCancelling;
    if (state.updateCancelling && !view.nonCancellable) {
      cancelBtn.textContent = t('update.cancellingBtn');
    }
  }
  return true;
}

export function renderSettingsModal(backdrop, m) {
  const showShellTab = state.supportsShellIntegration;
  if (!showShellTab && m.tab === 'shell') {
    m.tab = 'general';
  }
  const curLocale = i18n.currentLocale();
  const locales = i18n.listLocales();
  const draft = m.draftMenu || { ...DEFAULT_SHELL_MENU };
  const resolvedLabel = state.theme === 'dark' ? t('settings.themeDark') : t('settings.themeLight');

  const generalHtml = `
    <div class="settings-group">
      <div class="settings-group-title">${esc(t('settings.themeTitle'))}</div>
      <div class="settings-group-sub">${esc(
        state.themeMode === 'system'
          ? t('settings.themeSystemHint', { current: resolvedLabel })
          : t('settings.themeSub')
      )}</div>
      <div class="theme-cards">
        <button type="button" class="theme-card ${state.themeMode === 'system' ? 'selected' : ''}" data-set-theme="system">
          <span class="theme-card-ic">${IC.monitor(18)}</span>
          <span class="theme-card-name">${esc(t('settings.themeSystem'))}</span>
        </button>
        <button type="button" class="theme-card ${state.themeMode === 'light' ? 'selected' : ''}" data-set-theme="light">
          <span class="theme-card-ic">${IC.sun(18)}</span>
          <span class="theme-card-name">${esc(t('settings.themeLight'))}</span>
        </button>
        <button type="button" class="theme-card ${state.themeMode === 'dark' ? 'selected' : ''}" data-set-theme="dark">
          <span class="theme-card-ic">${IC.moon(18)}</span>
          <span class="theme-card-name">${esc(t('settings.themeDark'))}</span>
        </button>
      </div>
    </div>

    <div class="settings-group">
      <div class="settings-group-title">${esc(t('settings.langTitle'))}</div>
      <div class="settings-group-sub">${esc(t('settings.langSub'))}</div>
      <div class="lang-grid">
        ${locales.map((loc) => {
          const active = loc.code === curLocale;
          return `
            <button type="button" class="lang-card ${active ? 'selected' : ''}" data-set-lang="${esc(loc.code)}">
              <div class="lang-card-main">
                <span class="lang-card-name">${esc(loc.nativeName)}</span>
                <span class="lang-card-code mono">${esc(loc.code)}${loc.hasOverride ? ` · ${esc(t('cmd.langCustomTag'))}` : ''}</span>
              </div>
              <span class="lang-card-chk">${active ? IC.check() : ''}</span>
            </button>
          `;
        }).join('')}
      </div>
      <div class="field-row" style="margin-top:4px;flex-wrap:wrap">
        <button type="button" class="btn-std btn-sm" id="set-lang-dir">${IC.open(13)}<span>${esc(t('cmd.langOpenDir'))}</span></button>
        <button type="button" class="btn-std btn-sm" id="set-lang-reload">${IC.convert(13)}<span>${esc(t('cmd.langReload'))}</span></button>
      </div>
    </div>

    <div class="settings-group">
      <div class="settings-group-title">${esc(t('settings.extractTitle'))}</div>
      <div class="field-box" style="gap:8px">
        <label class="check-line">
          <input type="checkbox" id="set-smart-gui" ${state.smartExtractInGui ? 'checked' : ''} />
          <span>${esc(t('settings.smartExtractGui'))}</span>
        </label>
        <div class="scope-hint" style="margin-left:22px">${esc(t('settings.smartExtractGuiSub'))}</div>
      </div>
    </div>
  `;

  const pwList = Array.isArray(m.savedPasswords) ? m.savedPasswords : [];
  const vaultSupported = !!state.supportsSecretStorage;
  const revealedMap = m.revealedSecrets || {};
  const passwordsHtml = `
    <div class="settings-group">
      <div class="switch-card ${vaultSupported ? '' : 'dimmed'}">
        <div class="switch-card-info">
          <div class="switch-card-title">
            <span class="shell-dot ${vaultSupported && state.rememberPasswords ? 'on' : ''}"></span>
            <span>${esc(t('settings.pwMasterTitle'))}</span>
          </div>
          <div class="settings-group-sub" style="margin:0">${esc(vaultSupported ? t('settings.pwMasterSub') : t('settings.pwUnsupported'))}</div>
        </div>
        <button type="button" class="toggle-switch ${vaultSupported && state.rememberPasswords ? 'on' : ''}" id="set-pw-toggle" role="switch" aria-checked="${vaultSupported && state.rememberPasswords ? 'true' : 'false'}" ${vaultSupported ? '' : 'disabled'}>
          <span class="toggle-knob"></span>
        </button>
      </div>
    </div>

    <div class="settings-group ${vaultSupported ? '' : 'dimmed'}">
      <div class="settings-group-title">${esc(t('settings.pwAddTitle'))}</div>
      <div class="field-row">
        <div class="fluent-input" style="flex:1">
          <input type="password" id="set-pw-new" value="${esc(m.newPwInput || '')}" placeholder="${esc(t('settings.pwAddPh'))}" ${vaultSupported ? '' : 'disabled'} />
        </div>
        <div class="fluent-input" style="flex:0 0 156px">
          <input type="text" id="set-pw-hint" value="${esc(m.newPwHint || '')}" placeholder="${esc(t('settings.pwHintPh'))}" ${vaultSupported ? '' : 'disabled'} />
        </div>
        <button type="button" class="btn-primary" id="set-pw-add" ${vaultSupported ? '' : 'disabled'}>${esc(t('settings.pwAddBtn'))}</button>
      </div>
    </div>

    <div class="settings-group" style="flex:1;min-height:0">
      <div class="summary-row">
        <div class="settings-group-title">${esc(t('settings.pwListTitle', { count: pwList.length }))}</div>
        ${pwList.length > 0 ? `<button type="button" class="btn-ghost btn-sm danger" id="set-pw-clear">${esc(t('settings.pwClearAll'))}</button>` : ''}
      </div>
      <div class="pw-vault-list">
        ${m.loadingPasswords
          ? `<div class="pw-vault-empty">${esc(t('settings.pwLoading'))}</div>`
          : pwList.length === 0
            ? `<div class="pw-vault-empty">${esc(vaultSupported ? t('settings.pwEmpty') : t('settings.pwUnsupported'))}</div>`
            : pwList.map((item) => {
                const shown = Object.prototype.hasOwnProperty.call(revealedMap, item.id);
                const secretText = shown ? revealedMap[item.id] : '••••••••';
                const when = item.last_used > 0 ? formatUnixDateTime(item.last_used, false) : '';
                return `
                  <div class="pw-vault-row">
                    <div class="pw-vault-main">
                      <div class="pw-vault-secret mono">${esc(secretText)}</div>
                      <div class="pw-vault-meta">
                        <span>${esc(item.hint || t('settings.pwDefaultHint'))}</span>
                        ${when ? `<span class="mono">· ${esc(when)}</span>` : ''}
                      </div>
                    </div>
                    <div class="pw-vault-actions">
                      <button type="button" class="btn-ghost btn-sm" data-pw-reveal="${item.id}" ${vaultSupported ? '' : 'disabled'}>${esc(shown ? t('common.hide') : t('common.show'))}</button>
                      <button type="button" class="btn-ghost btn-sm danger" data-pw-del="${item.id}">${esc(t('common.delete'))}</button>
                    </div>
                  </div>
                `;
              }).join('')
        }
      </div>
    </div>
  `;

  const packDisabled = !m.shellEnabled || !draft.enable_pack_menu;
  const extDisabled = !m.shellEnabled || !draft.enable_extract_menu;

  const shellHtml = `
    <div class="settings-group">
      <div class="switch-card">
        <div class="switch-card-info">
          <div class="switch-card-title">
            <span class="shell-dot ${m.shellEnabled ? 'on' : ''}"></span>
            <span>${esc(t('settings.shellMasterTitle'))}</span>
          </div>
          <div class="settings-group-sub" style="margin:0">${esc(t('settings.shellMasterSub'))}</div>
        </div>
        <button type="button" class="toggle-switch ${m.shellEnabled ? 'on' : ''}" id="set-shell-toggle" role="switch" aria-checked="${m.shellEnabled ? 'true' : 'false'}" ${m.saving ? 'disabled' : ''}>
          <span class="toggle-knob"></span>
        </button>
      </div>
    </div>

    <div class="settings-group ${m.shellEnabled ? '' : 'dimmed'}">
      <div class="settings-group-title">${esc(t('settings.shellFeaturesTitle'))}</div>
      <div class="field-box" style="gap:9px">
        <label class="check-line">
          <input type="checkbox" data-ctx-key="enable_preview_pane" ${draft.enable_preview_pane ? 'checked' : ''} ${!m.shellEnabled ? 'disabled' : ''} />
          <span>${esc(t('settings.shellPreviewPane'))}</span>
        </label>
        <label class="check-line">
          <input type="checkbox" data-ctx-key="enable_pack_menu" ${draft.enable_pack_menu ? 'checked' : ''} ${!m.shellEnabled ? 'disabled' : ''} />
          <span>${esc(t('settings.shellPackMenu'))}</span>
        </label>
        <label class="check-line ctx-sub-indent ${packDisabled ? 'disabled-line' : ''}">
          <input type="checkbox" data-ctx-key="hide_pack_on_archive" ${draft.hide_pack_on_archive ? 'checked' : ''} ${packDisabled ? 'disabled' : ''} />
          <span>${esc(t('settings.shellHidePackOnArchive'))}</span>
        </label>
        <label class="check-line">
          <input type="checkbox" data-ctx-key="enable_extract_menu" ${draft.enable_extract_menu ? 'checked' : ''} ${!m.shellEnabled ? 'disabled' : ''} />
          <span>${esc(t('settings.shellExtractMenu'))}</span>
        </label>
      </div>
    </div>

    <div class="settings-group ${packDisabled ? 'dimmed' : ''}">
      <div class="settings-group-title">${esc(t('settings.ctxPackGroupTitle'))}</div>
      <div class="ctx-menu-grid">
        ${PACK_MENU_ITEMS.map((it) => `
          <label class="check-line">
            <input type="checkbox" data-ctx-key="${it.key}" ${draft[it.key] ? 'checked' : ''} ${packDisabled ? 'disabled' : ''} />
            <span>${esc(t(it.labelKey))}</span>
          </label>
        `).join('')}
      </div>
    </div>

    <div class="settings-group ${extDisabled ? 'dimmed' : ''}">
      <div class="settings-group-title">${esc(t('settings.ctxExtGroupTitle'))}</div>
      <div class="ctx-menu-grid">
        ${EXTRACT_MENU_ITEMS.map((it) => `
          <label class="check-line">
            <input type="checkbox" data-ctx-key="${it.key}" ${draft[it.key] ? 'checked' : ''} ${extDisabled ? 'disabled' : ''} />
            <span>${esc(t(it.labelKey))}</span>
          </label>
        `).join('')}
      </div>
    </div>
  `;

  const formatInstallMode = (mode) => {
    if (mode === 'windows_setup') return t('update.modeWinSetup');
    if (mode === 'windows_portable') return t('update.modeWinPortable');
    if (mode === 'macos_dmg') return t('update.modeMacDmg');
    if (mode === 'linux_appimage') return t('update.modeLinuxAppImage');
    return t('update.modeLinuxDeb');
  };

  const formatRegionTag = (region) => {
    if (region === 'cn') return t('update.mirrorRegionCn');
    if (region === 'hk') return t('update.mirrorRegionHk');
    return t('update.mirrorRegionGlobal');
  };

  const renderLatencyBadge = (id) => {
    const map = state.updateProbeResults;
    if (!map || !map[id]) return '';
    const r = map[id];
    if (!r.ok || r.latency_ms == null) {
      return `<span class="latency-badge fail">${esc(t('update.latencyFail'))}</span>`;
    }
    const ms = Number(r.latency_ms);
    const cls = ms <= 1200 ? 'fast' : 'mid';
    const label = ms >= 1000 ? `${(ms / 1000).toFixed(1)} s` : `${ms} ms`;
    return `<span class="latency-badge mono ${cls}">${esc(label)}</span>`;
  };

  const upd = state.updateInfo;
  const prog = state.updateProgress;
  const updBusy = state.updateDownloading || state.updateRestarting;
  const updLocked = updBusy || state.updateChecking;
  const selectedMirrorDraft = m.mirrorDraft || state.updateMirror || 'auto';
  const presets = (state.updatePresets && state.updatePresets.length > 0)
    ? state.updatePresets
    : [
        { id: 'cdn_gh_proxy', name: 'GH-Proxy CDN', region: 'cn', prefix: 'https://cdn.gh-proxy.org/', is_direct: false },
        { id: 'edgeone_gh_proxy', name: 'GH-Proxy EdgeOne', region: 'cn', prefix: 'https://edgeone.gh-proxy.org/', is_direct: false },
        { id: 'hk_gh_proxy', name: 'GH-Proxy Hong Kong', region: 'hk', prefix: 'https://hk.gh-proxy.org/', is_direct: false },
        { id: 'gh_proxy_org', name: 'GH-Proxy Main', region: 'cn', prefix: 'https://gh-proxy.org/', is_direct: false },
        { id: 'gh_proxy_com', name: 'GH-Proxy Backup', region: 'cn', prefix: 'https://gh-proxy.com/', is_direct: false },
        { id: 'ghproxy_net', name: 'GHProxy.net', region: 'cn', prefix: 'https://ghproxy.net/', is_direct: false },
        { id: 'direct', name: 'GitHub Direct', region: 'global', prefix: '', is_direct: true },
      ];

  let updateStatusHtml = '';
  if (upd) {
    const activeMirrorDisplay = formatMirrorDisplayName(upd.active_mirror_id, upd.active_mirror_name || state.updateMirror);
    if (upd.has_update) {
      let trustBadgeHtml = '';
      if (upd.asset_available) {
        const src = upd.sha256_source;
        const trustCls = upd.trust_verified ? '' : 'warn';
        const trustLabel = src === 'ed25519_verified'
          ? t('update.trustEd25519')
          : (src === 'github_api' || src === 'github_sidecar')
            ? t('update.trustGithub')
            : (src === 'unverified_mirror')
              ? t('update.trustUnverified')
              : t('update.trustNone');
        trustBadgeHtml = `<span class="update-trust-tag ${trustCls}">${esc(trustLabel)}</span>`;
      }

      let progHtml = '';
      let cancelDisabled = state.updateCancelling;
      if (updBusy && prog) {
        const view = computeProgressView(prog);
        cancelDisabled = view.nonCancellable || state.updateCancelling;
        progHtml = `
          <div class="update-prog-wrap">
            <div class="update-prog-meta">
              <span id="upd-prog-phase">${esc(view.phaseTxt)}</span>
              <span id="upd-prog-stats" class="mono">${esc(view.statsTxt)}</span>
            </div>
            <div class="update-prog-track" id="upd-prog-track" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${view.pct}">
              <div class="update-prog-fill" id="upd-prog-fill" style="width:${view.pct}%"></div>
            </div>
          </div>
        `;
      }

      const installBtnLabel = updBusy
        ? t('update.downloadingBtn')
        : (upd.supports_auto_relaunch ? t('update.installNowBtn') : t('update.downloadBtn'));
      const canInstall = !!(upd.asset_available && upd.asset_sha256 && upd.trust_verified && !updLocked);

      updateStatusHtml = `
        <div class="update-status-card has-update">
          <div class="update-ver-row">
            <div class="update-ver-jump mono">${esc(t('update.newVerTitle', { from: upd.current_version, to: upd.latest_version }))}</div>
            ${trustBadgeHtml}
          </div>
          ${upd.asset_available
            ? `<div class="settings-group-sub" style="margin:0">${esc(t('update.metaSize', {
                size: upd.asset_size > 0 ? formatBytes(upd.asset_size) : '—',
                mirror: activeMirrorDisplay,
              }))}</div>`
            : `<div class="settings-group-sub" style="margin:0;color:var(--danger)">${esc(t('update.assetMissing'))}</div>`
          }
          ${upd.notes ? `<div class="update-notes-box">${esc(upd.notes)}</div>` : ''}
          ${progHtml}
          <div class="field-row" style="flex-wrap:wrap;gap:6px">
            <button type="button" class="btn-primary btn-sm" id="set-upd-install" ${canInstall ? '' : 'disabled'}>
              ${IC.update(13)}<span>${esc(installBtnLabel)}</span>
            </button>
            ${updBusy
              ? `<button type="button" class="btn-std btn-sm" id="set-upd-cancel" ${cancelDisabled ? 'disabled' : ''}>${esc(state.updateCancelling ? t('update.cancellingBtn') : t('update.cancelBtn'))}</button>`
              : `<button type="button" class="btn-std btn-sm" id="set-upd-skip" ${updLocked ? 'disabled' : ''}>${esc(upd.is_skipped ? t('update.unskipBtn') : t('update.skipBtn'))}</button>`
            }
            <button type="button" class="btn-ghost btn-sm" id="set-upd-open-rel">${IC.ext(12)}<span>${esc(t('update.openReleaseBtn'))}</span></button>
          </div>
        </div>
      `;
    } else {
      updateStatusHtml = `
        <div class="update-status-card up-to-date">
          <div class="update-ver-row">
            <div class="update-ver-jump" style="color:var(--success)">${esc(t('update.upToDateTitle', { version: upd.current_version }))}</div>
            <button type="button" class="btn-ghost btn-sm" id="set-upd-open-rel">${IC.ext(12)}<span>${esc(t('update.openReleaseBtn'))}</span></button>
          </div>
          <div class="settings-group-sub" style="margin:0">${esc(t('update.upToDateMeta', { mirror: activeMirrorDisplay }))}</div>
        </div>
      `;
    }
  }

  const customIsBest = state.updateRecommendedMirror === 'custom';
  const updatesHtml = `
    <div class="settings-group">
      <div class="update-hero-card">
        <div class="update-hero-meta">
          <div class="update-hero-title">
            <span class="mono">${esc(t('update.heroTitle', { version: state.version }))}</span>
            <span class="update-mode-badge">${esc(formatInstallMode(state.installMode))}</span>
          </div>
          <div class="settings-group-sub" style="margin:0">${esc(t('update.heroSub'))}</div>
        </div>
        <button type="button" class="btn-primary btn-sm" id="set-upd-check" ${updLocked ? 'disabled' : ''}>
          ${IC.update(13)}<span>${esc(state.updateChecking ? t('update.checkingBtn') : t('update.checkBtn'))}</span>
        </button>
      </div>
    </div>

    ${updateStatusHtml}

    <div class="settings-group">
      <div class="switch-card">
        <div class="switch-card-info">
          <div class="switch-card-title">
            <span class="shell-dot ${state.autoCheckUpdates ? 'on' : ''}"></span>
            <span>${esc(t('update.autoCheckTitle'))}</span>
          </div>
          <div class="settings-group-sub" style="margin:0">${esc(t('update.autoCheckSub'))}</div>
        </div>
        <button type="button" class="toggle-switch ${state.autoCheckUpdates ? 'on' : ''}" id="set-upd-auto-toggle" role="switch" aria-checked="${state.autoCheckUpdates ? 'true' : 'false'}" ${updBusy ? 'disabled' : ''}>
          <span class="toggle-knob"></span>
        </button>
      </div>
    </div>

    <div class="settings-group">
      <div class="summary-row">
        <div>
          <div class="settings-group-title">${esc(t('update.mirrorsTitle'))}</div>
          <div class="settings-group-sub" style="margin:2px 0 0">${esc(t('update.mirrorsSub'))}</div>
        </div>
        <button type="button" class="btn-std btn-sm" id="set-upd-probe" ${state.mirrorProbing || updBusy ? 'disabled' : ''}>
          ${IC.zap(13)}<span>${esc(state.mirrorProbing ? t('update.testingMirrorsBtn') : t('update.testMirrorsBtn'))}</span>
        </button>
      </div>

      <div class="mirror-list" role="radiogroup" aria-label="${esc(t('update.mirrorsTitle'))}">
        <button type="button" class="mirror-row ${selectedMirrorDraft === 'auto' ? 'selected' : ''}" data-mirror-id="auto" role="radio" aria-checked="${selectedMirrorDraft === 'auto' ? 'true' : 'false'}" ${updLocked ? 'disabled' : ''}>
          <div class="mirror-row-left">
            <span class="mirror-radio">${selectedMirrorDraft === 'auto' ? '<span class="mirror-radio-dot"></span>' : ''}</span>
            <div class="mirror-info">
              <div class="mirror-name-row">
                <span>${esc(t('update.mirrorAutoName'))}</span>
                <span class="mirror-tag best">${esc(t('update.mirrorRecommended'))}</span>
              </div>
              <div class="mirror-host" title="${esc(t('update.mirrorAutoSub'))}">${esc(t('update.mirrorAutoSub'))}</div>
            </div>
          </div>
        </button>

        ${presets.map((p) => {
          const sel = selectedMirrorDraft === p.id;
          const isBest = state.updateRecommendedMirror && state.updateRecommendedMirror === p.id;
          const labelName = p.is_direct ? t('update.mirrorDirectName') : p.name;
          const hostTxt = p.is_direct ? t('update.mirrorDirectSub') : p.prefix;
          return `
            <button type="button" class="mirror-row ${sel ? 'selected' : ''}" data-mirror-id="${esc(p.id)}" role="radio" aria-checked="${sel ? 'true' : 'false'}" ${updLocked ? 'disabled' : ''}>
              <div class="mirror-row-left">
                <span class="mirror-radio">${sel ? '<span class="mirror-radio-dot"></span>' : ''}</span>
                <div class="mirror-info">
                  <div class="mirror-name-row">
                    <span>${esc(labelName)}</span>
                    <span class="mirror-tag">${esc(formatRegionTag(p.region))}</span>
                    ${isBest ? `<span class="mirror-tag best">${esc(t('update.mirrorFastestTag'))}</span>` : ''}
                  </div>
                  <div class="mirror-host mono" title="${esc(hostTxt)}">${esc(hostTxt)}</div>
                </div>
              </div>
              <div class="mirror-row-right">${renderLatencyBadge(p.id)}</div>
            </button>
          `;
        }).join('')}

        <button type="button" class="mirror-row ${selectedMirrorDraft === 'custom' ? 'selected' : ''}" data-mirror-id="custom" role="radio" aria-checked="${selectedMirrorDraft === 'custom' ? 'true' : 'false'}" ${updLocked ? 'disabled' : ''}>
          <div class="mirror-row-left">
            <span class="mirror-radio">${selectedMirrorDraft === 'custom' ? '<span class="mirror-radio-dot"></span>' : ''}</span>
            <div class="mirror-info">
              <div class="mirror-name-row">
                <span>${esc(t('update.mirrorCustomName'))}</span>
                ${customIsBest ? `<span class="mirror-tag best">${esc(t('update.mirrorFastestTag'))}</span>` : ''}
              </div>
              <div class="mirror-host" title="${esc(t('update.mirrorCustomSub'))}">${esc(t('update.mirrorCustomSub'))}</div>
            </div>
          </div>
          <div class="mirror-row-right">${renderLatencyBadge('custom')}</div>
        </button>

        ${selectedMirrorDraft === 'custom' ? `
          <div class="field-row" style="margin-top:3px">
            <div class="fluent-input" style="flex:1">
              <input type="text" id="set-upd-custom-url" class="mono" value="${esc(m.customMirrorDraft)}" placeholder="${esc(t('update.mirrorCustomPh'))}" ${updLocked ? 'disabled' : ''} />
            </div>
            <button type="button" class="btn-primary btn-sm" id="set-upd-custom-save" ${updLocked ? 'disabled' : ''}>${esc(t('update.mirrorCustomSave'))}</button>
          </div>
        ` : ''}
      </div>
    </div>
  `;

  const bodyHtml = m.tab === 'shell'
    ? shellHtml
    : m.tab === 'passwords'
      ? passwordsHtml
      : m.tab === 'updates'
        ? updatesHtml
        : generalHtml;

  const hasUnreadUpdate = !!(state.updateInfo && state.updateInfo.has_update && !state.updateInfo.is_skipped);

  backdrop.innerHTML = `
    <div class="modal-dialog settings-dialog">
      <div class="modal-header">
        <div class="modal-title">${esc(t('settings.title'))}</div>
        <button class="btn-ghost btn-icon" id="m-close" ${updBusy ? `disabled title="${esc(t('update.downloadingCloseTip'))}"` : ''}>✕</button>
      </div>
      <div class="settings-layout">
        <nav class="settings-nav">
          <button type="button" class="settings-tab ${m.tab === 'general' ? 'active' : ''}" data-set-tab="general" ${updBusy ? 'disabled' : ''}>
            <span class="ic">${IC.settings(14)}</span>
            <span>${esc(t('settings.tabGeneral'))}</span>
          </button>
          <button type="button" class="settings-tab ${m.tab === 'passwords' ? 'active' : ''}" data-set-tab="passwords" ${updBusy ? 'disabled' : ''}>
            <span class="ic">${IC.key(14)}</span>
            <span>${esc(t('settings.tabPasswords'))}</span>
          </button>
          ${showShellTab ? `
            <button type="button" class="settings-tab ${m.tab === 'shell' ? 'active' : ''}" data-set-tab="shell" ${updBusy ? 'disabled' : ''}>
              <span class="ic">${IC.columns(14)}</span>
              <span>${esc(t('settings.tabShell'))}</span>
            </button>
          ` : ''}
          <button type="button" class="settings-tab ${m.tab === 'updates' ? 'active' : ''}" data-set-tab="updates">
            <span class="ic">${IC.update(14)}</span>
            <span>${esc(t('settings.tabUpdates'))}</span>
            ${hasUnreadUpdate ? '<span class="tab-dot"></span>' : ''}
          </button>
        </nav>
        <div class="settings-pane" id="settings-pane">
          ${bodyHtml}
          ${m.tab === 'shell' && m.shellEnabled && m.dirty ? `<div class="scope-hint" style="color:var(--accent)">${esc(t('settings.shellUnsavedHint'))}</div>` : ''}
          ${m.errorMsg ? `<div class="alert-err" role="alert" aria-live="polite">${esc(m.errorMsg)}</div>` : ''}
          ${m.okMsg ? `<div class="alert-ok" role="status" aria-live="polite"><span>${esc(m.okMsg)}</span></div>` : ''}
        </div>
      </div>
      <div class="modal-footer ${m.tab === 'shell' ? 'split-footer' : ''}">
        ${m.tab === 'shell' ? `
          <button type="button" class="btn-ghost btn-sm" id="set-shell-reset" ${!m.shellEnabled || m.saving ? 'disabled' : ''}>${esc(t('settings.resetMenuDefaults'))}</button>
          <div class="field-row">
            <button type="button" class="btn-std" id="m-cancel" ${updBusy ? 'disabled' : ''}>${esc(t('common.close'))}</button>
            <button type="button" class="btn-primary" id="set-shell-apply" ${!m.shellEnabled || m.saving ? 'disabled' : ''}>${esc(m.saving ? t('settings.applying') : t('settings.applyShell'))}</button>
          </div>
        ` : `
          <button type="button" class="btn-primary" id="m-cancel" ${updBusy ? `disabled title="${esc(t('update.downloadingCloseTip'))}"` : ''}>${esc(t('common.close'))}</button>
        `}
      </div>
    </div>
  `;

  const close = () => {
    if (state.updateDownloading || state.updateRestarting) return;
    m.revealedSecrets = {};
    m.newPwInput = '';
    state.modal = null;
    renderModal();
  };
  backdrop.querySelector('#m-close')?.addEventListener('click', close);
  backdrop.querySelector('#m-cancel')?.addEventListener('click', close);

  const loadPasswords = async () => {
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
  };

  backdrop.querySelectorAll('[data-set-tab]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      if (state.updateDownloading || state.updateRestarting) return;
      const next = btn.dataset.setTab || 'general';
      if (m.tab === 'updates' && next !== 'updates') {
        // Discard unsaved custom mirror draft when navigating away
        m.mirrorDraft = state.updateMirror || 'auto';
        m.customMirrorDraft = state.customUpdateMirror || '';
        m.customMirrorDirty = false;
      }
      m.tab = next;
      m.okMsg = null;
      m.errorMsg = null;
      if (next === 'passwords' && m.savedPasswords === null) {
        loadPasswords();
      } else if (next === 'updates' && (!state.updatePresets || state.updatePresets.length === 0)) {
        renderModal();
        try {
          await loadUpdateSettings();
          if (state.modal === m && !m.customMirrorDirty) {
            m.mirrorDraft = state.updateMirror || 'auto';
            m.customMirrorDraft = state.customUpdateMirror || '';
          }
        } catch (e) {
          if (state.modal === m) m.errorMsg = parseErr(e).message;
        } finally {
          if (state.modal === m) renderModal();
        }
      } else {
        renderModal();
      }
    });
  });

  // General tab: Theme & Language & Smart Extract
  backdrop.querySelectorAll('[data-set-theme]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const mode = btn.dataset.setTheme || 'system';
      m.okMsg = null;
      m.errorMsg = null;
      await applyTheme(mode);
    });
  });

  backdrop.querySelectorAll('[data-set-lang]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const code = btn.dataset.setLang;
      if (!code) return;
      m.okMsg = null;
      m.errorMsg = null;
      i18n.setLocale(code);
    });
  });

  backdrop.querySelector('#set-lang-dir')?.addEventListener('click', async () => {
    try {
      const dir = await invoke('open_locales_dir');
      setStatus(t('status.localesDirOpened', { dir }), 'success');
    } catch (e) {
      m.errorMsg = parseErr(e).message;
      renderModal();
    }
  });

  backdrop.querySelector('#set-lang-reload')?.addEventListener('click', async () => {
    try {
      const list = await i18n.reloadExternal(invoke);
      m.okMsg = t('status.langReloaded', { count: list.length });
      m.errorMsg = null;
      setStatus(m.okMsg, 'success');
      renderModal();
    } catch (e) {
      m.errorMsg = parseErr(e).message;
      renderModal();
    }
  });

  backdrop.querySelector('#set-smart-gui')?.addEventListener('change', async (ev) => {
    await doSaveGeneralPrefs(state.rememberPasswords, ev.target.checked);
    renderModal();
  });

  // Passwords tab
  backdrop.querySelector('#set-pw-toggle')?.addEventListener('click', async () => {
    await doSaveGeneralPrefs(!state.rememberPasswords, state.smartExtractInGui);
    renderModal();
  });
  backdrop.querySelector('#set-pw-new')?.addEventListener('input', (ev) => {
    m.newPwInput = ev.target.value;
  });
  backdrop.querySelector('#set-pw-hint')?.addEventListener('input', (ev) => {
    m.newPwHint = ev.target.value;
  });
  const submitAddPw = async () => {
    if (!m.newPwInput) {
      m.errorMsg = t('pw.errEmpty');
      renderModal();
      return;
    }
    try {
      const list = await invoke('add_saved_password', {
        password: m.newPwInput,
        hint: (m.newPwHint || '').trim() || null,
      });
      m.savedPasswords = Array.isArray(list) ? list : [];
      state.savedPasswordCount = m.savedPasswords.length;
      m.newPwInput = '';
      m.newPwHint = '';
      m.errorMsg = null;
      m.okMsg = t('settings.pwAddedOk');
      renderModal();
    } catch (e) {
      m.errorMsg = parseErr(e).message;
      renderModal();
    }
  };
  backdrop.querySelector('#set-pw-add')?.addEventListener('click', submitAddPw);
  backdrop.querySelector('#set-pw-new')?.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') submitAddPw();
  });
  backdrop.querySelector('#set-pw-hint')?.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') submitAddPw();
  });
  backdrop.querySelectorAll('[data-pw-reveal]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = Number(btn.dataset.pwReveal);
      if (!m.revealedSecrets) m.revealedSecrets = {};
      if (Object.prototype.hasOwnProperty.call(m.revealedSecrets, id)) {
        delete m.revealedSecrets[id];
        renderModal();
        return;
      }
      try {
        const secret = await invoke('reveal_saved_password', { id });
        if (state.modal === m) {
          m.revealedSecrets[id] = String(secret ?? '');
          m.errorMsg = null;
          renderModal();
        }
      } catch (e) {
        if (state.modal === m) {
          m.errorMsg = parseErr(e).message;
          renderModal();
        }
      }
    });
  });
  backdrop.querySelectorAll('[data-pw-del]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = Number(btn.dataset.pwDel);
      try {
        const list = await invoke('delete_saved_password', { id });
        m.savedPasswords = Array.isArray(list) ? list : [];
        state.savedPasswordCount = m.savedPasswords.length;
        if (m.revealedSecrets) delete m.revealedSecrets[id];
        m.okMsg = null;
        renderModal();
      } catch (e) {
        m.errorMsg = parseErr(e).message;
        renderModal();
      }
    });
  });
  backdrop.querySelector('#set-pw-clear')?.addEventListener('click', async () => {
    try {
      await invoke('clear_saved_passwords');
      m.savedPasswords = [];
      state.savedPasswordCount = 0;
      m.revealedSecrets = {};
      m.okMsg = t('settings.pwClearedOk');
      m.errorMsg = null;
      renderModal();
    } catch (e) {
      m.errorMsg = parseErr(e).message;
      renderModal();
    }
  });

  // Shell tab: master toggle & menu checkboxes
  const runApply = async (nextEnabled) => {
    m.saving = true;
    m.errorMsg = null;
    m.okMsg = null;
    renderModal();
    try {
      const payloadCfg = nextEnabled ? m.draftMenu : state.shellMenu;
      const res = await doApplyShellSettings(nextEnabled, payloadCfg);
      if (!res) return;
      m.shellEnabled = !!res.enabled;
      if (nextEnabled) m.dirty = false;
      m.okMsg = res.message || (m.shellEnabled ? t('status.shellToggleOn') : t('status.shellToggleOff'));
    } catch (e) {
      m.errorMsg = parseErr(e).message;
    } finally {
      m.saving = false;
      if (state.modal === m) renderModal();
    }
  };

  backdrop.querySelector('#set-shell-toggle')?.addEventListener('click', () => {
    runApply(!m.shellEnabled);
  });

  backdrop.querySelectorAll('[data-ctx-key]').forEach((chk) => {
    chk.addEventListener('change', (ev) => {
      const key = chk.dataset.ctxKey;
      if (!key) return;
      m.draftMenu[key] = ev.target.checked;
      m.dirty = true;
      m.okMsg = null;
      m.errorMsg = null;
      const pane = document.getElementById('settings-pane');
      const savedTop = pane ? pane.scrollTop : 0;
      renderModal();
      const nextPane = document.getElementById('settings-pane');
      if (nextPane) nextPane.scrollTop = savedTop;
    });
  });

  backdrop.querySelector('#set-shell-reset')?.addEventListener('click', () => {
    m.draftMenu = { ...DEFAULT_SHELL_MENU };
    m.dirty = true;
    m.okMsg = null;
    m.errorMsg = null;
    renderModal();
  });

  backdrop.querySelector('#set-shell-apply')?.addEventListener('click', () => {
    runApply(true);
  });

  // Updates & Acceleration Mirrors tab
  const preserveScrollRender = () => {
    const pane = document.getElementById('settings-pane');
    const savedTop = pane ? pane.scrollTop : 0;
    renderModal();
    const nextPane = document.getElementById('settings-pane');
    if (nextPane) nextPane.scrollTop = savedTop;
  };

  backdrop.querySelector('#set-upd-check')?.addEventListener('click', async () => {
    if (state.updateChecking || state.updateDownloading || state.updateRestarting) return;
    m.errorMsg = null;
    m.okMsg = null;
    // Update button to "checking..." immediately before awaiting
    const p = doCheckForUpdate(null, null);
    preserveScrollRender();
    try {
      await p;
    } catch (e) {
      if (state.modal === m) m.errorMsg = parseErr(e).message;
    } finally {
      if (state.modal === m) preserveScrollRender();
    }
  });

  backdrop.querySelector('#set-upd-auto-toggle')?.addEventListener('click', async () => {
    if (state.updateDownloading || state.updateRestarting) return;
    m.errorMsg = null;
    m.okMsg = null;
    try {
      // Always persist against committed mirror settings (never an unsaved custom draft)
      await doSaveUpdateSettings(!state.autoCheckUpdates, state.updateMirror, state.customUpdateMirror);
      preserveScrollRender();
    } catch (e) {
      m.errorMsg = parseErr(e).message;
      preserveScrollRender();
    }
  });

  backdrop.querySelector('#set-upd-probe')?.addEventListener('click', async () => {
    if (state.mirrorProbing || state.updateDownloading || state.updateRestarting) return;
    m.errorMsg = null;
    m.okMsg = null;
    const customCandidate = (
      selectedMirrorDraft === 'custom'
        ? (m.customMirrorDraft || '')
        : (state.customUpdateMirror || '')
    ).trim();
    const p = doTestUpdateMirrors(customCandidate || null);
    preserveScrollRender();
    try {
      const rep = await p;
      const okCount = ((rep && rep.results) || []).filter((r) => r.ok).length;
      if (state.modal === m) {
        if (okCount > 0) {
          m.okMsg = t('update.probeDoneOk', { count: okCount });
        } else {
          m.errorMsg = t('update.probeAllFailed');
        }
      }
    } catch (e) {
      if (state.modal === m) m.errorMsg = parseErr(e).message;
    } finally {
      if (state.modal === m) preserveScrollRender();
    }
  });

  backdrop.querySelectorAll('[data-mirror-id]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = btn.dataset.mirrorId;
      if (!id || state.updateDownloading || state.updateChecking || state.updateRestarting) return;
      m.errorMsg = null;
      m.okMsg = null;
      if (id === 'custom') {
        // Keep custom selection local to modal draft until saved (never pollute global state)
        m.mirrorDraft = 'custom';
        preserveScrollRender();
        setTimeout(() => document.getElementById('set-upd-custom-url')?.focus(), 10);
        return;
      }
      try {
        await doSaveUpdateSettings(state.autoCheckUpdates, id, state.customUpdateMirror);
        m.mirrorDraft = state.updateMirror;
        m.customMirrorDirty = false;
        m.okMsg = t('update.savedOk');
        preserveScrollRender();
      } catch (e) {
        m.errorMsg = parseErr(e).message;
        preserveScrollRender();
      }
    });
  });

  backdrop.querySelector('#set-upd-custom-url')?.addEventListener('input', (ev) => {
    m.customMirrorDraft = ev.target.value;
    m.customMirrorDirty = true;
    // Clear stale custom-node probe badge once URL is edited
    if (state.updateProbeResults && state.updateProbeResults.custom) {
      delete state.updateProbeResults.custom;
      if (state.updateRecommendedMirror === 'custom') {
        state.updateRecommendedMirror = null;
      }
    }
  });

  const saveCustomMirror = async () => {
    if (state.updateDownloading || state.updateChecking || state.updateRestarting) return;
    m.errorMsg = null;
    m.okMsg = null;
    try {
      await doSaveUpdateSettings(state.autoCheckUpdates, 'custom', m.customMirrorDraft);
      m.mirrorDraft = 'custom';
      m.customMirrorDraft = state.customUpdateMirror;
      m.customMirrorDirty = false;
      m.okMsg = t('update.savedOk');
      preserveScrollRender();
    } catch (e) {
      m.errorMsg = parseErr(e).message;
      preserveScrollRender();
    }
  };
  backdrop.querySelector('#set-upd-custom-save')?.addEventListener('click', saveCustomMirror);
  backdrop.querySelector('#set-upd-custom-url')?.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') saveCustomMirror();
  });

  backdrop.querySelector('#set-upd-install')?.addEventListener('click', async () => {
    if (state.updateDownloading || state.updateChecking || state.updateRestarting) return;
    m.errorMsg = null;
    m.okMsg = null;
    try {
      const out = await doInstallUpdate();
      if (out) {
        setStatus(out.message, 'success');
        if (state.modal === m) {
          m.okMsg = out.message;
          preserveScrollRender();
        }
      }
    } catch (e) {
      const err = parseErr(e);
      if (state.modal === m) {
        if (err.code === 'CANCELLED') {
          m.okMsg = err.message;
        } else {
          m.errorMsg = err.message;
        }
        preserveScrollRender();
      }
    }
  });

  backdrop.querySelector('#set-upd-cancel')?.addEventListener('click', () => {
    doCancelUpdateDownload();
  });

  backdrop.querySelector('#set-upd-skip')?.addEventListener('click', async () => {
    if (!state.updateInfo || state.updateDownloading || state.updateChecking) return;
    m.errorMsg = null;
    m.okMsg = null;
    try {
      const nextVer = state.updateInfo.is_skipped ? null : state.updateInfo.latest_version;
      await doSkipUpdateVersion(nextVer);
      if (nextVer) {
        m.okMsg = t('update.skippedOk', { version: nextVer });
      }
      preserveScrollRender();
    } catch (e) {
      m.errorMsg = parseErr(e).message;
      preserveScrollRender();
    }
  });

  backdrop.querySelector('#set-upd-open-rel')?.addEventListener('click', () => {
    openReleasePage((state.updateInfo && state.updateInfo.release_url) || null);
  });
}
