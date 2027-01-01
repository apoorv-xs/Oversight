/* --- OVERSIGHT Entry Point --- */

import { state } from './state';
import { toggleAiCapture, updateBackgroundStats, handleStartCapture, updateFlowTimeout, setSensitivityPreset, resetBaselineDataset, toggleSimulator, exportSecurityDossier, hideToTray, triggerSimulatedAttack } from './api';
import { initGlobeViz, resizeGlobe } from './globe';
import { initHeartbeat } from './heartbeat';
import { initConfidenceCurve } from './confidence';
import { fetchWhitelist } from './ui';
import { toggleScannerModal, runFullSecurityScan, switchScannerTab, toggleSoundState } from './ui/scanner';
import { toggleNotificationOverlay, clearNotifications } from './ui/notifications';
import { closeExplainabilityModal } from './ui/render';
import { initConnectionsDrawer, toggleConnectionsDrawer, exportFilteredCsv, exportFilteredJson } from './ui/table';
import { audio } from './audio';
(window as any).toggleScannerModal = toggleScannerModal;

// Import all CSS so Vite bundles them
import '../static/css/variables.css';
import '../static/css/base.css';
import '../static/css/layout.css';
import '../static/css/components/brand-panels.css';
import '../static/css/components/flows.css';
import '../static/css/components/stats-tech.css';
import '../static/css/components/buttons.css';
import '../static/css/components/terminal.css';
import '../static/css/components/scanner.css';
import '../static/css/components/radar-hud.css';
import '../static/css/components/utilities.css';
import '../static/css/notifications.css';

// Expose togglePanel to window for inline onclick in index.html
(window as any).togglePanel = function (btn: HTMLElement) {
  const overlay = btn.closest('aside');
  if (!overlay) return;
  overlay.classList.toggle('collapsed');
  const svg = btn.querySelector('svg');
  if (svg) svg.style.transform = overlay.classList.contains('collapsed') ? 'rotate(180deg)' : 'rotate(0deg)';
};

// AI Sensitivity Presets
(window as any).selectSensitivityPreset = async function (preset: 'aggressive' | 'balanced' | 'conservative') {
  const aggrBtn = document.getElementById('btnPresetAggr');
  const balBtn = document.getElementById('btnPresetBal');
  const consBtn = document.getElementById('btnPresetCons');
  const label = document.getElementById('labelSensitivityPreset');

  [aggrBtn, balBtn, consBtn].forEach(b => b?.classList.remove('active'));
  if (preset === 'aggressive') aggrBtn?.classList.add('active');
  if (preset === 'balanced') balBtn?.classList.add('active');
  if (preset === 'conservative') consBtn?.classList.add('active');
  if (label) label.textContent = preset.toUpperCase();

  await setSensitivityPreset(preset);
};

// Baseline Purge (honest copy: no legacy learned_baseline.csv)
(window as any).confirmPurgeBaseline = async function () {
  const confirmed = window.confirm(
    "RESET MODEL BASELINE:\n\nAre you sure you want to restore the embedded factory autoencoder weights (model_weights.json) and clear session whitelist overrides?"
  );
  if (confirmed) {
    await resetBaselineDataset();
  }
};

// In-App Demo / Traffic Simulator Mode
(window as any).toggleDemoMode = async function () {
  audio.playClick();
  await toggleSimulator('medium', 'mixed');
};



function setupInteractions(): void {
  const btnToggle = document.getElementById('btnToggleCapture');
  if (btnToggle) btnToggle.addEventListener('click', toggleAiCapture);

  // Top bar actions (strict CSP compliant: zero inline onclick handlers)
  document.getElementById('btnSimulateAttack')?.addEventListener('click', (e) => {
    e.stopPropagation();
    document.getElementById('simulateDropdown')?.classList.toggle('open');
  });
  document.querySelectorAll<HTMLButtonElement>('#simulateDropdown button[data-attack-kind]').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.getElementById('simulateDropdown')?.classList.remove('open');
      const kind = btn.dataset.attackKind || 'syn_scan';
      triggerSimulatedAttack(kind);
    });
  });
  document.getElementById('btnToggleDemo')?.addEventListener('click', () => (window as any).toggleDemoMode?.());
  document.getElementById('btnToggleTable')?.addEventListener('click', () => toggleConnectionsDrawer());
  document.getElementById('btnToggleEco')?.addEventListener('click', () => (window as any).toggleEcoMode?.());
  document.getElementById('btnHideToTray')?.addEventListener('click', () => hideToTray());
  document.getElementById('btnExportDossier')?.addEventListener('click', () => exportSecurityDossier());
  document.getElementById('btnOpenScanner')?.addEventListener('click', () => toggleScannerModal());
  document.getElementById('btnToggleSound')?.addEventListener('click', () => toggleSoundState());
  document.getElementById('btnNotifications')?.addEventListener('click', () => toggleNotificationOverlay());

  // Panel collapse buttons
  document.querySelectorAll<HTMLButtonElement>('button[data-collapse-panel]').forEach((btn) => {
    btn.addEventListener('click', () => (window as any).togglePanel?.(btn));
  });

  // Sensitivity presets & baseline purge
  document.getElementById('btnPresetAggr')?.addEventListener('click', () => (window as any).selectSensitivityPreset?.('aggressive'));
  document.getElementById('btnPresetBal')?.addEventListener('click', () => (window as any).selectSensitivityPreset?.('balanced'));
  document.getElementById('btnPresetCons')?.addEventListener('click', () => (window as any).selectSensitivityPreset?.('conservative'));
  document.getElementById('btnResetBaseline')?.addEventListener('click', () => (window as any).confirmPurgeBaseline?.());

  // Connections & Alerts drawer controls
  const connDrawer = document.getElementById('connectionsDrawer');
  connDrawer?.addEventListener('click', (e) => {
    if (e.target === connDrawer) toggleConnectionsDrawer(false);
  });
  document.getElementById('btnCloseConn')?.addEventListener('click', () => toggleConnectionsDrawer(false));
  document.getElementById('btnUndoRetrain')?.addEventListener('click', () => (window as any).undoRetrainClick?.());
  document.getElementById('btnResetModel')?.addEventListener('click', () => (window as any).resetModelClick?.());
  document.getElementById('btnEmergencyUnblock')?.addEventListener('click', () => (window as any).emergencyUnblockClick?.());
  document.getElementById('btnExportCsv')?.addEventListener('click', () => exportFilteredCsv());
  document.getElementById('btnExportJson')?.addEventListener('click', () => exportFilteredJson());
  document.getElementById('btnSortMse')?.addEventListener('click', () => (window as any).sortConnTable?.('mse'));
  document.getElementById('btnSortHits')?.addEventListener('click', () => (window as any).sortConnTable?.('hit_count'));
  document.getElementById('btnAddAllowlist')?.addEventListener('click', () => (window as any).submitAllowlistForm?.());
  document.querySelectorAll<HTMLButtonElement>('.conn-filter-chip[data-conn-filter]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const mode = (btn.dataset.connFilter || 'all') as 'all' | 'alerts' | 'allowlisted';
      (window as any).setConnFilter?.(mode, btn);
    });
  });

  // Notifications overlay
  document.getElementById('btnClearNotif')?.addEventListener('click', () => clearNotifications());
  document.getElementById('btnCloseNotif')?.addEventListener('click', () => toggleNotificationOverlay());

  // Security Scanner / Posture modal
  const scannerOverlay = document.getElementById('scannerOverlay');
  scannerOverlay?.addEventListener('click', (e) => {
    if (e.target === scannerOverlay) toggleScannerModal();
  });
  document.getElementById('btnRunScan')?.addEventListener('click', () => runFullSecurityScan());
  document.getElementById('btnCloseScanner')?.addEventListener('click', () => toggleScannerModal());
  document.getElementById('tabScannerAudit')?.addEventListener('click', () => switchScannerTab('AUDIT'));
  document.getElementById('tabScannerWhitelist')?.addEventListener('click', () => switchScannerTab('WHITELIST'));

  // Explainability modal
  const explainOverlay = document.getElementById('explainabilityOverlay');
  explainOverlay?.addEventListener('click', (e) => {
    if (e.target === explainOverlay) closeExplainabilityModal();
  });
  document.getElementById('btnCloseExplain')?.addEventListener('click', () => closeExplainabilityModal());
  document.getElementById('btnDismissExplain')?.addEventListener('click', () => closeExplainabilityModal());

  // Keyboard shortcuts modal
  const shortcutsOverlay = document.getElementById('keyboardShortcutsOverlay');
  shortcutsOverlay?.addEventListener('click', (e) => {
    if (e.target === shortcutsOverlay) (window as any).toggleKeyboardShortcutsModal?.();
  });
  document.getElementById('btnCloseShortcuts')?.addEventListener('click', () => (window as any).toggleKeyboardShortcutsModal?.());
  document.getElementById('btnDismissShortcuts')?.addEventListener('click', () => (window as any).toggleKeyboardShortcutsModal?.());

  const statBoxAnomalies = document.getElementById('statBoxAnomalies');
  const statBoxSafe = document.getElementById('statBoxSafe');

  if (statBoxAnomalies && statBoxSafe) {
    const toggleWaterfallFilter = (mode: 'ANOMALIES' | 'SAFE') => {
      state.upperLeftFilter = mode;
      if (mode === 'ANOMALIES') {
        statBoxAnomalies.classList.add('active');
        statBoxSafe.classList.remove('active');
      } else {
        statBoxAnomalies.classList.remove('active');
        statBoxSafe.classList.add('active');
      }
      if (mode === 'SAFE') fetchWhitelist().then(() => import('./ui/render').then(m => m.renderStreamList()));
      else import('./ui/render').then(m => m.renderStreamList());
    };
    statBoxAnomalies.addEventListener('click', () => toggleWaterfallFilter('ANOMALIES'));
    statBoxSafe.addEventListener('click', () => toggleWaterfallFilter('SAFE'));
  }

  // Flow Timeout Slider
  const inputTimeout = document.getElementById('inputFlowTimeout') as HTMLInputElement | null;
  const labelTimeout = document.getElementById('labelFlowTimeout');
  if (inputTimeout && labelTimeout) {
    inputTimeout.addEventListener('input', (e) => { labelTimeout.textContent = `${(e.target as HTMLInputElement).value}s`; });
    inputTimeout.addEventListener('change', async (e) => {
      const val = (e.target as HTMLInputElement).value;
      updateFlowTimeout(parseInt(val, 10));
    });
  }

  // Right Panel Filters
  const rightAll = document.getElementById('btnFilterRightAll');
  const rightExt = document.getElementById('btnFilterRightExternal');
  const rightLoc = document.getElementById('btnFilterRightLocal');

  if (rightAll && rightExt && rightLoc) {
    const updateRightFilter = (mode: 'ALL' | 'EXTERNAL' | 'LOCAL', btn: HTMLElement) => {
      state.rightPanelFilter = mode;
      [rightAll, rightExt, rightLoc].forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      import('./ui/render').then(m => { m.renderActiveFlowsList(); });
    };
    rightAll.addEventListener('click', () => updateRightFilter('ALL', rightAll));
    rightExt.addEventListener('click', () => updateRightFilter('EXTERNAL', rightExt));
    rightLoc.addEventListener('click', () => updateRightFilter('LOCAL', rightLoc));
  }

  // Clear Selection
  const clearSelectionBtn = document.getElementById('btnClearSelection');
  if (clearSelectionBtn) {
    clearSelectionBtn.addEventListener('click', () => {
      state.selectedFlowId = null;
      state.lockedOnIp = null;
      clearSelectionBtn.style.display = 'none';
      import('./globe').then(m => m.updateGlobeData());
      import('./ui/render').then(m => { m.renderActiveFlowsList(); m.renderStreamList(); });
    });
  }

  // Global click-outside handler for dropdowns/popovers and selection clearing
  document.addEventListener('click', (e) => {
    const target = e.target as HTMLElement;
    const simDd = document.getElementById('simulateDropdown');
    if (simDd?.classList.contains('open') && !target.closest('.simulate-menu-wrap')) {
      simDd.classList.remove('open');
    }
    const demoPop = document.getElementById('demoInfoPopover');
    if (demoPop?.classList.contains('open') && !target.closest('#demoInfoPopover') && !target.closest('#wasmDemoBadge')) {
      demoPop.classList.remove('open');
    }

    if (!state.selectedFlowId && !state.lockedOnIp) return;
    if (state.justSelected) { state.justSelected = false; return; }

    const isInteractive = !!(e.target as HTMLElement).closest('button') ||
      !!(e.target as HTMLElement).closest('input') ||
      !!(e.target as HTMLElement).closest('a') ||
      !!(e.target as HTMLElement).closest('.matrix-item') ||
      !!(e.target as HTMLElement).closest('.radar-blip') ||
      !!(e.target as HTMLElement).closest('.stat-box') ||
      !!(e.target as HTMLElement).closest('.toast') ||
      !!(e.target as HTMLElement).closest('.notif-panel') ||
      !!(e.target as HTMLElement).closest('.scanner-modal') ||
      !!(e.target as HTMLElement).closest('.keyboard-shortcuts-content') ||
      !!(e.target as HTMLElement).closest('.panel-header') ||
      !!(e.target as HTMLElement).closest('aside') ||
      !!(e.target as HTMLElement).closest('header') ||
      !!(e.target as HTMLElement).closest('footer') ||
      !!(e.target as HTMLElement).closest('.notif-overlay') ||
      !!(e.target as HTMLElement).closest('#globeViz');

    if (!isInteractive && clearSelectionBtn && clearSelectionBtn.style.display !== 'none') clearSelectionBtn.click();
  });
}

function startHeaderClock(): void {
  const clockEl = document.getElementById('headerClock');
  if (!clockEl) return;
  function update(): void {
    const now = new Date();
    clockEl.textContent = `${String(now.getHours()).padStart(2, '0')}:${String(now.getMinutes()).padStart(2, '0')}:${String(now.getSeconds()).padStart(2, '0')}`;
  }
  update();
  setInterval(update, 1000);
}


function setupKeyboardShortcuts(): void {
  (window as any).toggleKeyboardShortcutsModal = function () {
    const overlay = document.getElementById('keyboardShortcutsOverlay');
    if (!overlay) return;
    audio.playClick();
    overlay.classList.toggle('active');
  };

  window.addEventListener('keydown', (e) => {
    const tag = (document.activeElement?.tagName || '').toUpperCase();
    if (tag === 'INPUT' || tag === 'TEXTAREA') return;

    const key = e.key;
    if (key === ' ' || key === 'Spacebar') { e.preventDefault(); document.getElementById('btnToggleCapture')?.click(); }
    else if (key === 'c' || key === 'C') { document.getElementById('btnClearSelection')?.click(); }
    else if (key === 'a' || key === 'A') { document.getElementById('statBoxAnomalies')?.click(); }
    else if (key === 's' || key === 'S') { document.getElementById('statBoxSafe')?.click(); }
    else if (key === 'd' || key === 'D') { import('./ui/scanner').then(m => m.toggleScannerModal()); }
    else if (key === 'h' || key === 'H' || key === '?') { (window as any).toggleKeyboardShortcutsModal(); }
    else if (key === 'Escape') {
      // Ordered Escape stack: close topmost open dropdown/popover/modal/drawer first.
      const simDd = document.getElementById('simulateDropdown');
      if (simDd?.classList.contains('open')) { simDd.classList.remove('open'); return; }
      const demoPop = document.getElementById('demoInfoPopover');
      if (demoPop?.classList.contains('open')) { demoPop.classList.remove('open'); return; }
      const explainOverlay = document.getElementById('explainabilityOverlay');
      if (explainOverlay?.classList.contains('active')) { closeExplainabilityModal(); return; }
      const shortcutsOverlay = document.getElementById('keyboardShortcutsOverlay');
      if (shortcutsOverlay?.classList.contains('active')) { (window as any).toggleKeyboardShortcutsModal(); return; }
      const notifOverlay = document.getElementById('notifOverlay');
      if (notifOverlay?.classList.contains('active')) { toggleNotificationOverlay(); return; }
      const scannerOverlay = document.getElementById('scannerOverlay');
      if (scannerOverlay?.classList.contains('active')) { toggleScannerModal(); return; }
      const connDrawerEl = document.getElementById('connectionsDrawer');
      if (connDrawerEl?.classList.contains('open')) { toggleConnectionsDrawer(false); return; }
    }
  });
}

/* ─── DOM Ready ─── */

document.addEventListener('DOMContentLoaded', () => {
  // Pause CSS animations when hidden
  document.addEventListener('visibilitychange', () => {
    document.documentElement.classList.toggle('page-hidden', document.hidden);
  });

  startHeaderClock();

  try { setupInteractions(); } catch (e) { console.error('Error setting up UI interactions:', e); }
  try { setupKeyboardShortcuts(); } catch (e) { console.error('Error setting up keyboard shortcuts:', e); }

  // Connect Tauri v2 telemetry stream immediately on boot
  try { handleStartCapture(false); } catch (err) { console.error('Error starting telemetry:', err); }

  try { initConnectionsDrawer(); } catch (e) { console.error('Error initializing Connections table:', e); }
  try { initGlobeViz(); } catch (e) { console.error('Error initializing 3D globe:', e); }
  try { initHeartbeat(); } catch (e) { console.error('Error initializing heartbeat:', e); }
  try { initConfidenceCurve(); } catch (e) { console.error('Error initializing confidence curve:', e); }

  try {
    updateBackgroundStats();
    setInterval(updateBackgroundStats, 5000);
  } catch (e) { console.error('Error starting telemetry polling loop:', e); }

  try { fetchWhitelist(); } catch (e) { console.error('Error fetching initial whitelist:', e); }

  // Geolocation
  if ('geolocation' in navigator) {
    navigator.geolocation.getCurrentPosition(
      (position) => {
        state.userLat = position.coords.latitude;
        state.userLng = position.coords.longitude;
        if (state.globeWorld) state.globeWorld.pointOfView({ lat: state.userLat, lng: state.userLng, altitude: 1.8 });
      },
      (error) => console.warn('Geolocation denied or failed. Using default fallback coordinates.', error),
    );
  }

  // Panel resize observer
  try {
    const leftPanel = document.querySelector('.left-overlay');
    const rightPanel = document.querySelector('.right-overlay');
    const updatePanelWidths = () => {
      const leftWidth = leftPanel && !leftPanel.classList.contains('collapsed') ? (leftPanel as HTMLElement).offsetWidth + 16 : 0;
      const rightWidth = rightPanel && !rightPanel.classList.contains('collapsed') ? (rightPanel as HTMLElement).offsetWidth + 16 : 0;
      document.documentElement.style.setProperty('--left-panel-width', `${leftWidth}px`);
      document.documentElement.style.setProperty('--right-panel-width', `${rightWidth}px`);
      resizeGlobe();
    };

    if (leftPanel && rightPanel) {
      const observer = new ResizeObserver(() => updatePanelWidths());
      observer.observe(leftPanel);
      observer.observe(rightPanel);
      updatePanelWidths();
      window.addEventListener('load', updatePanelWidths);
    }
  } catch (e) { console.error('Error setting up panel ResizeObserver:', e); }
});
