import { state } from './state';
import { trackFlow, prependToStream } from './ui/core';
import { showAnomalyToast, showSystemToast, addToNotificationHistory, clearDashboardUi } from './ui/notifications';
import { renderStreamList, updatePanelDots } from './ui/render';
import { addGlobeArc, syncGlobeTheme, updateGlobeData } from './globe';
import { pushTableRow, getFilteredRows, renderAllowlistPanel, type TableDriver } from './ui/table';
import { audio } from './audio';
import { heartbeatViz } from './heartbeat';
import { confidenceViz } from './confidence';
import { formatTimestampToTimeStr, nowTimeStr, isValidIpOrCidr, ipMatchesAllowlistEntry, isProtectedLocalIp, escapeHtml } from './utils';

export const isTauri =
  typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;

interface TelemetryFlow {
  timestamp: string;
  duration: number;
  packets: number;
  bytes: number;
  src: string;
  src_host: string;
  dst: string;
  dst_host: string;
  sport: number;
  dport: number;
  proto: number;
  process_name: string;
  alert_type: string;
  stage: string;
  is_anomaly: boolean;
  is_blocklist: boolean;
  reconstruction_error: number;
  top_drivers?: TableDriver[];
  hit_count?: number;
  peak_mse?: number;
  raw_features: number[];
  geo: { lat: number; lng: number; city: string; country: string };
}

interface TelemetryTick {
  flows: TelemetryFlow[];
  mode: 'LIVE' | 'DEMO';
  capture_status?: string;
  status_note: string;
  total_packets: number;
  active_flows: number;
  ai_anomalies: number;
  blocklist_hits: number;
  threshold: number;
  baseline_flows: number;
  adaptive_pct: number;
  is_capturing: boolean;
  audit_score: number;
  undo_depth?: number;
}

interface RetrainResult {
  old_mse: number;
  new_mse: number;
  threshold: number;
  swapped: boolean;
  rejected_reason?: string | null;
  undo_depth?: number;
}

const ALLOWLIST_STORAGE_KEY = 'oversight_v2_allowlist';
let tauriInitialized = false;
let wasmEngine: any = null;
let wasmLoopTimer: ReturnType<typeof setInterval> | null = null;
let warningTimer: ReturnType<typeof setTimeout> | null = null;
let retrainTimer: ReturnType<typeof setTimeout> | null = null;
const wasmWhitelist: Array<{ src: string; dst: string; dport: number }> = [];
const wasmFeatureCache = new Map<string, number[]>();
const simulatedBlockedIps = new Set<string>();

interface AllowlistStore {
  processes: string[];
  ip_entries: string[];
}

let localAllowlist: AllowlistStore = (() => {
  try {
    const raw = typeof localStorage !== 'undefined' ? localStorage.getItem(ALLOWLIST_STORAGE_KEY) : null;
    if (raw) {
      const parsed = JSON.parse(raw);
      return {
        processes: Array.isArray(parsed.processes) ? parsed.processes : [],
        ip_entries: Array.isArray(parsed.ip_entries) ? parsed.ip_entries : [],
      };
    }
  } catch { /* ignore */ }
  return { processes: [], ip_entries: [] };
})();

function saveLocalAllowlist(): void {
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(ALLOWLIST_STORAGE_KEY, JSON.stringify(localAllowlist));
    }
  } catch { /* ignore */ }
}

export function getAllowlistEntries(): AllowlistStore {
  return {
    processes: [...localAllowlist.processes],
    ip_entries: [...localAllowlist.ip_entries],
  };
}

export async function addAllowlistEntry(
  kind: 'process' | 'ip',
  value: string,
  silent = false
): Promise<void> {
  const norm = value.trim();
  if (!norm) return;
  if (kind === 'process') {
    if (norm.length > 64) {
      if (!silent) showSystemToast('ALLOWLIST VALIDATION', 'Process name must be 64 characters or fewer.', true);
      return;
    }
    const lc = norm.toLowerCase();
    if (!localAllowlist.processes.includes(lc)) localAllowlist.processes.push(lc);
  } else {
    if (!isValidIpOrCidr(norm)) {
      if (!silent) showSystemToast('ALLOWLIST VALIDATION', `Invalid IP/CIDR entry: ${norm.slice(0, 48)}`, true);
      return;
    }
    if (!localAllowlist.ip_entries.includes(norm)) localAllowlist.ip_entries.push(norm);
  }
  saveLocalAllowlist();

  if (isTauri) {
    try {
      const { invoke } = await import('@tauri-apps/api/core');
      await invoke('add_allowlist_rule', { kind, value: norm });
    } catch (e) {
      if (!silent) showSystemToast('ALLOWLIST ERROR', String(e), true);
      return;
    }
  }
  if (!silent) showSystemToast('ALLOWLIST UPDATED', `Added ${kind}: ${norm}`, false);
}

export async function removeAllowlistEntry(kind: 'process' | 'ip', value: string): Promise<void> {
  const norm = value.trim();
  const lc = norm.toLowerCase();
  if (kind === 'process') {
    localAllowlist.processes = localAllowlist.processes.filter((p) => p !== lc);
    for (let i = wasmWhitelist.length - 1; i >= 0; i--) {
      if (wasmWhitelist[i].src.trim().toLowerCase() === lc) wasmWhitelist.splice(i, 1);
    }
    state.whitelist = state.whitelist.filter((w) => w.src.trim().toLowerCase() !== lc);
  } else {
    localAllowlist.ip_entries = localAllowlist.ip_entries.filter((ip) => ip !== norm);
    for (let i = wasmWhitelist.length - 1; i >= 0; i--) {
      if (ipMatchesAllowlistEntry(wasmWhitelist[i].dst, norm)) wasmWhitelist.splice(i, 1);
    }
    state.whitelist = state.whitelist.filter((w) => !ipMatchesAllowlistEntry(w.dst, norm));
  }
  saveLocalAllowlist();

  const safeEl = document.getElementById('aiSafeFlows');
  if (safeEl) safeEl.innerText = String(Math.max(state.whitelist.length, wasmWhitelist.length));

  if (isTauri) {
    try {
      const { invoke } = await import('@tauri-apps/api/core');
      await invoke('remove_allowlist_entry', { kind, value: norm });
    } catch (e) {
      showSystemToast('ALLOWLIST ERROR', String(e), true);
    }
  }
}

function isFlowAllowlisted(proc: string, dst: string, src?: string, dport?: number): boolean {
  const procLc = (proc || '').trim().toLowerCase();
  if (procLc && localAllowlist.processes.includes(procLc)) return true;
  if (localAllowlist.ip_entries.some((entry) => ipMatchesAllowlistEntry(dst, entry))) return true;
  const checkList = (list: Array<{ src: string; dst: string; dport: number }>) =>
    list.some((w) => {
      if (typeof dport === 'number' && w.dst === dst && w.dport === dport) return true;
      if (src && typeof dport === 'number' && w.src === src && w.dst === dst && w.dport === dport) return true;
      if (procLc && w.src.trim().toLowerCase() === procLc && w.dst === dst) return true;
      return false;
    });
  return checkList(wasmWhitelist) || checkList(state.whitelist || []);
}

function mapFlow(f: TelemetryFlow) {
  return {
    timestamp: f.timestamp,
    duration: f.duration,
    packets: f.packets,
    bytes: f.bytes,
    src: f.src,
    src_host: f.process_name ? `${f.process_name}` : f.src_host,
    dst: f.dst,
    dst_host: f.dst_host,
    sport: f.sport,
    dport: f.dport,
    process_name: f.process_name,
    alert_type: f.alert_type,
    reconstruction_error: f.reconstruction_error,
    raw_features: f.raw_features,
    geo: f.geo,
    stage: f.stage,
    is_blocklist: f.is_blocklist,
    top_drivers: f.top_drivers || [],
  };
}

function triggerThemeFlash(cls: string, ms: number): void {
  document.body.classList.add(cls);
  syncGlobeTheme();
  if (cls === 'warning-mode') {
    if (warningTimer) clearTimeout(warningTimer);
    warningTimer = setTimeout(() => {
      document.body.classList.remove(cls);
      syncGlobeTheme();
    }, ms);
  }
  if (cls === 'retraining-mode') {
    if (retrainTimer) clearTimeout(retrainTimer);
    retrainTimer = setTimeout(() => {
      document.body.classList.remove(cls);
      syncGlobeTheme();
    }, ms);
  }
}

function updateNpcapBanner(captureStatus?: string): void {
  const banner = document.getElementById('npcapSetupBanner');
  if (!banner) return;
  if (!isTauri || captureStatus === 'live') {
    banner.style.display = 'none';
    return;
  }
  if (captureStatus === 'npcap_missing' || captureStatus === 'npcap_admin_only') {
    banner.style.display = 'flex';
    banner.textContent =
      captureStatus === 'npcap_missing'
        ? 'Npcap not installed (Demo Mode active). Install Npcap with "WinPcap API-compatible mode" enabled for live capture.'
        : 'Npcap detected (requires Administrator rights for live capture). Running Demo Mode; ensure "WinPcap API-compatible mode" is enabled.';
  }
}

function applyTick(tick: TelemetryTick): void {
  state.isCapturing = tick.is_capturing;
  updateNpcapBanner(tick.capture_status);

  const elPackets = document.getElementById('barPackets');
  if (elPackets) elPackets.textContent = tick.total_packets.toLocaleString();
  const elFlows = document.getElementById('barFlows');
  if (elFlows) elFlows.textContent = String(tick.active_flows);
  const elThresh = document.getElementById('barThreshold');
  if (elThresh) elThresh.textContent = tick.threshold.toFixed(4);
  const elBase = document.getElementById('barBaseline');
  if (elBase) elBase.textContent = tick.baseline_flows.toLocaleString();
  const elPct = document.getElementById('barAdaptivePct');
  if (elPct) elPct.textContent = `${Math.round(tick.adaptive_pct)}%`;
  const elFill = document.getElementById('barProgressFill');
  if (elFill) elFill.style.width = `${Math.min(100, Math.round(tick.adaptive_pct))}%`;
  const elEngine = document.getElementById('barEngineStatus');
  if (elEngine) {
    if (!tick.is_capturing) {
      elEngine.textContent = 'PAUSED';
      elEngine.style.color = 'var(--text-secondary)';
    } else if (tick.capture_status === 'live_sockets') {
      elEngine.textContent = 'LIVE (SOCKETS)';
      elEngine.style.color = 'var(--status-safe)';
    } else if (tick.capture_status === 'live') {
      elEngine.textContent = 'LIVE (NPCAP)';
      elEngine.style.color = 'var(--status-safe)';
    } else {
      elEngine.textContent = 'DEMO MODE';
      elEngine.style.color = 'var(--status-safe)';
    }
  }
  const undoBtn = document.getElementById('btnUndoRetrain') as HTMLButtonElement | null;
  if (undoBtn && typeof tick.undo_depth === 'number') {
    undoBtn.disabled = tick.undo_depth === 0;
    undoBtn.title = tick.undo_depth === 0 ? 'Nothing to undo yet' : `Undo last model update (${tick.undo_depth} available)`;
  }

  const demoBtn = document.getElementById('btnToggleDemo') as HTMLButtonElement | null;
  if (demoBtn) {
    if (!isTauri) {
      demoBtn.style.display = 'none';
    } else {
      const canLive = tick.capture_status === 'live';
      if (tick.mode === 'DEMO') {
        demoBtn.textContent = 'Switch to Live';
        demoBtn.disabled = !canLive;
        demoBtn.title = canLive
          ? 'Switch to live Npcap capture'
          : 'Live capture requires Npcap and Administrator privileges';
      } else {
        demoBtn.textContent = 'Switch to Demo';
        demoBtn.disabled = false;
        demoBtn.title = 'Switch to simulated Demo Mode traffic';
      }
    }
  }
  const liveBadge = document.getElementById('liveModeBadge');
  if (liveBadge && isTauri) {
    if (!tick.is_capturing) {
      liveBadge.textContent = 'ENGINE PAUSED';
      liveBadge.className = 'mode-pill';
    } else if (tick.mode === 'LIVE' && tick.capture_status === 'live') {
      liveBadge.textContent = 'LIVE CAPTURE (NPCAP)';
      liveBadge.className = 'mode-pill live';
    } else if (tick.capture_status === 'live_sockets') {
      liveBadge.textContent = 'LIVE CAPTURE (SOCKETS)';
      liveBadge.className = 'mode-pill live';
      liveBadge.title = 'Live Windows IPv4/IPv6 process & connection visibility + FireHOL Stage 1 active. Run as Administrator (or install Npcap without Admin-only restriction) for full 14-feature wire-packet AI scoring.';
    } else {
      liveBadge.textContent = 'DEMO MODE';
      liveBadge.className = 'mode-pill demo';
    }
  }

  state.adaptive = {
    new_since_retrain: 0,
    is_retraining: false,
    retrain_threshold: 100,
    model_threshold: tick.threshold,
    total_baseline: tick.baseline_flows,
  };

  for (const raw of tick.flows) {
    if (simulatedBlockedIps.has(raw.dst) || simulatedBlockedIps.has(raw.src)) continue;
    wasmFeatureCache.set(`${raw.src}|${raw.dst}|${raw.dport}`, raw.raw_features);
    if (wasmFeatureCache.size > 256) wasmFeatureCache.clear();

    const allowed = isFlowAllowlisted(raw.process_name, raw.dst, raw.src, raw.dport);
    const effectiveAnomaly = !allowed && raw.is_anomaly;

    pushTableRow({
      id: `${raw.process_name}-${raw.dst}-${raw.dport}`,
      timeMs: Date.now(),
      timeStr: nowTimeStr(),
      process_name: raw.process_name,
      src: raw.src,
      dst: raw.dst,
      city: raw.geo?.city || 'Unknown',
      country: raw.geo?.country || '',
      dport: raw.dport,
      proto: raw.proto,
      mse: raw.reconstruction_error,
      stage: raw.stage,
      is_anomaly: effectiveAnomaly,
      is_allowlisted: allowed,
      hit_count: raw.hit_count || 1,
      peak_mse: raw.peak_mse || raw.reconstruction_error,
      top_drivers: raw.top_drivers || [],
      raw_features: raw.raw_features,
    });

    if (allowed) continue;

    const mapped = mapFlow(raw);
    if (state.lockedOnIp && mapped.src !== state.lockedOnIp && mapped.dst !== state.lockedOnIp) continue;

    if (effectiveAnomaly) {
      prependToStream(mapped as any, true);
      trackFlow(mapped as any, true);
      addGlobeArc(mapped as any, true);
      showAnomalyToast(mapped as any);
      addToNotificationHistory(mapped as any);
      audio.playAlarm();
      if (heartbeatViz) heartbeatViz.pulse(1, true);
      if (confidenceViz) confidenceViz.addPacket(raw.reconstruction_error, tick.threshold, true);
      triggerThemeFlash('warning-mode', 2500);
    } else {
      prependToStream(mapped as any, false);
      trackFlow(mapped as any, false);
      addGlobeArc(mapped as any, false);
      if (heartbeatViz) heartbeatViz.pulse(0.45, false);
      if (confidenceViz) confidenceViz.addPacket(raw.reconstruction_error, tick.threshold, false);
    }
  }

  updatePanelDots();
}

function applyBrowserChrome(): void {
  const brand = document.querySelector('.top-nav-overlay .brand');
  if (isTauri) {
    if (brand && !document.getElementById('liveModeBadge')) {
      const badge = document.createElement('span');
      badge.id = 'liveModeBadge';
      badge.textContent = 'STARTING...';
      badge.className = 'mode-pill';
      brand.appendChild(badge);
    }
    return;
  }

  const hideBtn = document.getElementById('btnHideToTray');
  if (hideBtn) hideBtn.style.display = 'none';

  const demoBtn = document.getElementById('btnToggleDemo');
  if (demoBtn) demoBtn.style.display = 'none';

  const soundBtn = document.getElementById('btnToggleSound');
  if (soundBtn && !audio.isEnabled) {
    soundBtn.title = 'Unmute Audio (muted by default in browser demo)';
  }

  if (brand && !document.getElementById('wasmDemoBadge')) {
    const badge = document.createElement('button');
    badge.id = 'wasmDemoBadge';
    badge.type = 'button';
    badge.className = 'mode-pill demo';
    badge.textContent = 'DEMO: SIMULATED';
    badge.title = 'Runs the real 82 KB Rust WASM engine on simulated flows. Download the 3.8 MB Windows 11 app for live packet capture.';
    badge.onclick = () => {
      const pop = document.getElementById('demoInfoPopover');
      if (pop) pop.classList.toggle('open');
    };
    brand.appendChild(badge);
  }
}

async function ensureWasmEngine(): Promise<any> {
  if (wasmEngine) return wasmEngine;
  const mod = await import('./wasm/oversight_wasm.js');
  await mod.default();
  wasmEngine = new mod.OversightWasmEngine();
  (window as any).__OVERSIGHT_WASM_READY__ = true;
  return wasmEngine;
}

export function handleStartCapture(clearUi = false): void {
  applyBrowserChrome();
  state.isCapturing = true;
  const btnToggle = document.getElementById('btnToggleCapture');
  if (btnToggle) {
    btnToggle.textContent = 'Stop Engine';
    btnToggle.classList.add('is-active');
  }
  const elEngine = document.getElementById('barEngineStatus');
  if (elEngine) {
    elEngine.textContent = isTauri ? 'STARTING...' : 'WASM DEMO';
    elEngine.style.color = 'var(--status-safe)';
  }
  if (clearUi) clearDashboardUi();
  initSocketEvents();
  if (audio.isEnabled) audio.startHum();

  if (!state.radarSweepInterval) {
    if (audio.isEnabled) audio.playRadarSweep();
    state.radarSweepInterval = setInterval(() => {
      if (state.isCapturing && audio.isEnabled && document.visibilityState === 'visible') audio.playRadarSweep();
    }, 4000);
  }
}

export function handleStopCapture(errorMsg: string | null = null): void {
  state.isCapturing = false;
  const btnToggle = document.getElementById('btnToggleCapture');
  if (btnToggle) {
    btnToggle.textContent = 'Start Engine';
    btnToggle.classList.remove('is-active');
  }
  const elEngine = document.getElementById('barEngineStatus');
  if (elEngine) {
    elEngine.textContent = 'PAUSED';
    elEngine.style.color = 'var(--text-secondary)';
  }
  audio.stopHum();
  if (state.radarSweepInterval) {
    clearInterval(state.radarSweepInterval);
    state.radarSweepInterval = null;
  }
  if (errorMsg) showSystemToast('CAPTURE ENGINE FAILURE', errorMsg, true);
}

export async function toggleAiCapture(): Promise<void> {
  try {
    if (isTauri) {
      const { invoke } = await import('@tauri-apps/api/core');
      if (state.isCapturing) {
        await invoke('stop_capture');
        handleStopCapture();
      } else {
        await invoke('start_capture');
        handleStartCapture(false);
      }
    } else if (state.isCapturing) {
      handleStopCapture();
    } else {
      handleStartCapture(false);
    }
  } catch (err) {
    showSystemToast('CAPTURE ERROR', String(err), true);
  }
}

export async function initSocketEvents(): Promise<void> {
  if (tauriInitialized) return;
  tauriInitialized = true;
  applyBrowserChrome();

  if (isTauri) {
    const { listen } = await import('@tauri-apps/api/event');
    await listen<TelemetryTick>('telemetry-tick', (event) => {
      applyTick(event.payload);
    });
    await listen<any>('model-hotswapped', (event) => {
      const payload = event.payload;
      const oldMse = Number(payload?.old_mse || 0);
      const newMse = Number(payload?.new_mse || 0);
      const improved = Math.abs(newMse - oldMse) >= 1e-6 && newMse < oldMse;
      if (payload?.swapped && improved) {
        triggerThemeFlash('retraining-mode', 4500);
        audio.playPing();
        const note = `MSE ${oldMse.toFixed(4)} -> ${newMse.toFixed(4)} (${payload.label})`;
        showSystemToast('MODEL HOT-SWAPPED', note, false);
      }
    });
    updateBackgroundStats();
  } else {
    try {
      const eng = await ensureWasmEngine();
      const firstTick = JSON.parse(eng.tick_demo()) as TelemetryTick;
      applyTick(firstTick);

      if (!wasmLoopTimer) {
        let ticks = 0;
        wasmLoopTimer = setInterval(() => {
          if (!state.isCapturing || !wasmEngine) return;
          ticks++;
          if (ticks % 10 === 0) {
            const payload = JSON.parse(wasmEngine.tick_demo()) as TelemetryTick;
            applyTick(payload);
          }
        }, 50);
      }
    } catch (err) {
      console.error('WASM initialization failed:', err);
      showSystemToast('WASM INIT ERROR', String(err), true);
    }
  }
}

export async function updateBackgroundStats(): Promise<void> {
  if (!isTauri) return;
  try {
    const { invoke } = await import('@tauri-apps/api/core');
    const snap = await invoke<TelemetryTick>('get_initial_state');
    state.isCapturing = snap.is_capturing;
    updateNpcapBanner(snap.capture_status);
    const btnToggle = document.getElementById('btnToggleCapture');
    if (btnToggle) {
      btnToggle.textContent = snap.is_capturing ? 'Stop Engine' : 'Start Engine';
      btnToggle.classList.toggle('is-active', snap.is_capturing);
    }
    const elEngine = document.getElementById('barEngineStatus');
    if (elEngine) {
      elEngine.textContent = !snap.is_capturing
        ? 'ENGINE IDLE'
        : snap.capture_status === 'live'
          ? 'LIVE CAPTURE'
          : 'DEMO FALLBACK';
    }
    const liveBadge = document.getElementById('liveModeBadge');
    if (liveBadge) {
      if (!snap.is_capturing) {
        liveBadge.textContent = 'ENGINE PAUSED';
        liveBadge.className = 'mode-pill';
      } else if (snap.mode === 'LIVE' && snap.capture_status === 'live') {
        liveBadge.textContent = 'LIVE CAPTURE (NPCAP)';
        liveBadge.className = 'mode-pill live';
      } else if (snap.capture_status === 'live_sockets') {
        liveBadge.textContent = 'LIVE CAPTURE (SOCKETS)';
        liveBadge.className = 'mode-pill live';
        liveBadge.title = 'Live Windows IPv4/IPv6 process & connection visibility + FireHOL Stage 1 active. Run as Administrator (or install Npcap without Admin-only restriction) for full 14-feature wire-packet AI scoring.';
      } else {
        liveBadge.textContent = 'DEMO MODE';
        liveBadge.className = 'mode-pill demo';
      }
    }
    const demoBtn = document.getElementById('btnToggleDemo') as HTMLButtonElement | null;
    if (demoBtn) {
      const canLive = snap.capture_status === 'live';
      if (snap.mode === 'DEMO') {
        demoBtn.textContent = 'Switch to Live';
        demoBtn.disabled = !canLive;
        demoBtn.title = canLive
          ? 'Switch to live Npcap capture'
          : 'Live capture requires Npcap and Administrator privileges';
      } else {
        demoBtn.textContent = 'Switch to Demo';
        demoBtn.disabled = false;
        demoBtn.title = 'Switch to simulated Demo Mode traffic';
      }
    }
    const elThresh = document.getElementById('barThreshold');
    if (elThresh) elThresh.textContent = snap.threshold.toFixed(4);
    const elBase = document.getElementById('barBaseline');
    if (elBase) elBase.textContent = snap.baseline_flows.toLocaleString();
  } catch (e) {
    console.warn('get_initial_state failed:', e);
  }
}

let wasmFlowTimeoutSeconds = 5;

export function getWasmFlowTimeoutSeconds(): number {
  return wasmFlowTimeoutSeconds;
}

export async function updateFlowTimeout(seconds: number): Promise<void> {
  const clamped = Math.max(2, Math.min(30, Math.round(Number(seconds) || 5)));
  if (isTauri) {
    try {
      const { invoke } = await import('@tauri-apps/api/core');
      await invoke('set_flow_timeout', { seconds: clamped });
    } catch { /* ignore */ }
    return;
  }
  wasmFlowTimeoutSeconds = clamped;
  const cutoffMs = Date.now() - clamped * 1000;
  state.recentFlows = state.recentFlows.filter((f: any) => !f.lastSeen || f.lastSeen >= cutoffMs);
  (window as any).__OVERSIGHT_WASM_TIMEOUT_S__ = clamped;
  showSystemToast('FLOW TIMEOUT UPDATED', `Demo flow retention set to ${clamped}s.`, false);
}

export async function setSensitivityPreset(preset: 'aggressive' | 'balanced' | 'conservative'): Promise<void> {
  try {
    if (isTauri) {
      const { invoke } = await import('@tauri-apps/api/core');
      await invoke('set_sensitivity', { preset });
    } else {
      const eng = await ensureWasmEngine();
      eng.set_sensitivity(preset);
    }
    showSystemToast('SENSITIVITY UPDATED', `Threshold preset switched to ${preset.toUpperCase()}`, false);
  } catch (e) {
    console.warn('set_sensitivity failed:', e);
  }
}

export async function undoLastRetrain(): Promise<void> {
  try {
    if (isTauri) {
      const { invoke } = await import('@tauri-apps/api/core');
      const ok = await invoke<boolean>('undo_last_retrain');
      showSystemToast(
        ok ? 'RETRAIN UNDONE' : 'UNDO RING EMPTY',
        ok ? 'Restored previous autoencoder snapshot.' : 'No earlier snapshot available.',
        !ok
      );
    } else {
      const eng = await ensureWasmEngine();
      const ok = Boolean(eng.undo_last_retrain());
      showSystemToast(
        ok ? 'RETRAIN UNDONE' : 'UNDO RING EMPTY',
        ok ? 'Restored previous WASM model snapshot.' : 'No earlier snapshot available.',
        !ok
      );
    }
  } catch (e) {
    showSystemToast('UNDO FAILED', String(e), true);
  }
}

export async function resetBaselineDataset(): Promise<void> {
  try {
    if (isTauri) {
      const { invoke } = await import('@tauri-apps/api/core');
      await invoke('reset_baseline');
    } else {
      const eng = await ensureWasmEngine();
      eng.reset_to_baseline();
      wasmWhitelist.length = 0;
    }
    triggerThemeFlash('retraining-mode', 2500);
    showSystemToast('MODEL RESET', 'Restored immutable factory baseline weights.', false);
  } catch (e) {
    showSystemToast('RESET FAILED', String(e), true);
  }
}

export async function emergencyUnblockAll(): Promise<void> {
  if (!isTauri) return;
  try {
    const { invoke } = await import('@tauri-apps/api/core');
    const msg = await invoke<string>('emergency_unblock_all');
    showSystemToast('EMERGENCY UNBLOCK', msg, false);
  } catch (e) {
    showSystemToast('UNBLOCK ERROR', String(e), true);
  }
}

export async function toggleSimulator(_rate = 'medium', _mode = 'mixed'): Promise<void> {
  try {
    if (isTauri) {
      const { invoke } = await import('@tauri-apps/api/core');
      const mode = await invoke<string>('toggle_demo_mode');
      showSystemToast('MODE SWITCHED', `Capture engine now in ${mode} mode.`, false);
    } else {
      const eng = await ensureWasmEngine();
      eng.simulate_attack('syn_scan');
      const payload = JSON.parse(eng.tick_demo()) as TelemetryTick;
      applyTick(payload);
      showSystemToast('WASM LIVE DEMO', 'Running pure-Rust 14-8-4-8-14 autoencoder in browser.', false);
    }
  } catch (e) {
    showSystemToast('MODE SWITCH FAILED', String(e), true);
  }
}

export async function triggerSimulatedAttack(kind: string): Promise<void> {
  try {
    if (isTauri) {
      const { invoke } = await import('@tauri-apps/api/core');
      await invoke('simulate_attack', { kind });
    } else {
      const eng = await ensureWasmEngine();
      eng.simulate_attack(kind);
      const payload = JSON.parse(eng.tick_demo()) as TelemetryTick;
      applyTick(payload);
    }
    triggerThemeFlash('warning-mode', 4000);
    if (audio.isEnabled) audio.playAlarm();
    showSystemToast('SIMULATION INJECTED', `Triggered ${kind.replace('_', ' ').toUpperCase()} scenario.`, true);
  } catch (e) {
    showSystemToast('SIMULATION ERROR', String(e), true);
  }
}

export async function retrainNormalFlow(
  src: string,
  dst: string,
  dport: number,
  rawFeatures?: number[],
  processName?: string
): Promise<RetrainResult | null> {
  const cleanProc = (processName || '').trim();
  const useProcessRule = cleanProc.length > 0 && cleanProc.length <= 64;
  const useIpRule = !useProcessRule && isValidIpOrCidr(dst) && !isProtectedLocalIp(dst);
  const wlSrc = cleanProc || src;

  // 1. Immediately persist deterministic allowlist rule (silent to avoid duplicate toast)
  if (useProcessRule) {
    void addAllowlistEntry('process', cleanProc, true);
  } else if (useIpRule) {
    void addAllowlistEntry('ip', dst, true);
  }

  // 2. Ensure rule is reflected immediately in both wasmWhitelist and state.whitelist
  const existsInWasm = wasmWhitelist.some((w) => w.src === wlSrc && w.dst === dst && w.dport === dport);
  if (!existsInWasm) {
    wasmWhitelist.push({ src: wlSrc, dst, dport });
  }
  const existsInState = state.whitelist.some((w) => w.src === wlSrc && w.dst === dst && w.dport === dport);
  if (!existsInState) {
    state.whitelist = [...state.whitelist, { src: wlSrc, dst, dport }];
  }

  // 3. Immediately resolve/remove matching grouped card(s) from state.streamEvents
  const targetKey = `${wlSrc}|${dst}`.toLowerCase();
  const beforeLen = state.streamEvents.length;
  state.streamEvents = state.streamEvents.filter((ev: any) => {
    const evProc = String(ev.process_name || ev.src_host || ev.src || '').trim();
    const evKey = String(ev.groupKey || `${evProc}|${ev.dst}`).toLowerCase();
    return !(evKey === targetKey || ev.dst === dst);
  });
  const removedCount = beforeLen - state.streamEvents.length;

  const anomalyEl = document.getElementById('aiAnomalies');
  if (anomalyEl) {
    const currentAnom = parseInt(anomalyEl.innerText || '0', 10) || 0;
    const nextAnom = Math.max(0, currentAnom - (removedCount > 0 ? removedCount : 1));
    anomalyEl.innerText = String(nextAnom);
  }
  const safeEl = document.getElementById('aiSafeFlows');
  if (safeEl) {
    safeEl.innerText = String(Math.max(state.whitelist.length, wasmWhitelist.length));
  }

  renderStreamList(true);
  renderAllowlistPanel();
  updatePanelDots();

  // 4. Single clear confirmation toast
  const label = cleanProc || dst || `${src}:${dport}`;
  showSystemToast('WHITELISTED & RESOLVED', `Marked normal & added to Whitelist (${label} -> ${dst}).`, false);
  if (audio.isEnabled) audio.playPing();

  // 5. Run replay-guarded Adam retraining in the background (never show red error on holdout rejection)
  try {
    if (isTauri) {
      void (async () => {
        try {
          const { invoke } = await import('@tauri-apps/api/core');
          await invoke('retrain_normal_flow', {
            src,
            dst,
            dport,
            features: rawFeatures && rawFeatures.length === 14 ? rawFeatures : null,
          });
        } catch {
          // Whitelist rule already resolved this flow cleanly; suppress holdout rejection error toast.
        }
      })();
      return null;
    }

    const eng = await ensureWasmEngine();
    const cached =
      rawFeatures && rawFeatures.length === 14
        ? rawFeatures
        : wasmFeatureCache.get(`${src}|${dst}|${dport}`) || [];
    const res = JSON.parse(eng.retrain_normal_flow(JSON.stringify(cached))) as RetrainResult;
    (window as any).__LAST_WASM_HOTSWAP__ = res;
    if (res.swapped) {
      triggerThemeFlash('retraining-mode', 4500);
    }
    return res;
  } catch {
    return null;
  }
}

export async function blockIp30m(ip: string): Promise<void> {
  if (isProtectedLocalIp(ip)) {
    showSystemToast(
      'PROTECTED ADDRESS',
      `Blocked action rejected: ${ip} is a loopback, LAN, link-local, or protected address.`,
      true
    );
    return;
  }
  try {
    if (isTauri) {
      const { invoke } = await import('@tauri-apps/api/core');
      const msg = await invoke<string>('block_ip_30m', { ip });
      showSystemToast('ACTIVE BLOCK', msg, false);
    } else {
      simulatedBlockedIps.add(ip);
      state.activeArcs = state.activeArcs.filter((a: any) => a.dst !== ip && a.src !== ip);
      updateGlobeData();
      showSystemToast(
        'SIMULATED 30M BLOCK',
        `Simulated 30m block for ${ip} (download Windows app for live Firewall IPS)`,
        false
      );
    }
  } catch (err) {
    showSystemToast('BLOCK GUARD', String(err), true);
  }
}

export async function hideToTray(): Promise<void> {
  if (!isTauri) return;
  try {
    const { invoke } = await import('@tauri-apps/api/core');
    await invoke('hide_to_tray');
  } catch { /* ignore */ }
}

export async function fetchWhitelistEntries(): Promise<Array<{ src: string; dst: string; dport: number }>> {
  if (isTauri) {
    const { invoke } = await import('@tauri-apps/api/core');
    return invoke<Array<{ src: string; dst: string; dport: number }>>('get_whitelist');
  }
  return [...wasmWhitelist];
}

export async function removeWhitelistRule(src: string, dst: string, dport: number): Promise<void> {
  const srcLc = (src || '').trim().toLowerCase();
  const dstNorm = (dst || '').trim();

  if (isTauri) {
    const { invoke } = await import('@tauri-apps/api/core');
    await invoke('remove_whitelist', { src, dst, dport });
  }

  for (let i = wasmWhitelist.length - 1; i >= 0; i--) {
    if (wasmWhitelist[i].src === src && wasmWhitelist[i].dst === dst && wasmWhitelist[i].dport === dport) {
      wasmWhitelist.splice(i, 1);
    }
  }
  state.whitelist = state.whitelist.filter(
    (w) => !(w.src === src && w.dst === dst && w.dport === dport)
  );

  // Keep localAllowlist consistent when deleting from WHITELIST MANAGER
  if (srcLc && localAllowlist.processes.includes(srcLc)) {
    localAllowlist.processes = localAllowlist.processes.filter((p) => p !== srcLc);
    if (isTauri) {
      try {
        const { invoke } = await import('@tauri-apps/api/core');
        await invoke('remove_allowlist_entry', { kind: 'process', value: src.trim() });
      } catch { /* ignore */ }
    }
  }
  if (dstNorm && localAllowlist.ip_entries.includes(dstNorm)) {
    localAllowlist.ip_entries = localAllowlist.ip_entries.filter((ip) => ip !== dstNorm);
    if (isTauri) {
      try {
        const { invoke } = await import('@tauri-apps/api/core');
        await invoke('remove_allowlist_entry', { kind: 'ip', value: dstNorm });
      } catch { /* ignore */ }
    }
  }
  saveLocalAllowlist();

  const safeEl = document.getElementById('aiSafeFlows');
  if (safeEl) safeEl.innerText = String(Math.max(state.whitelist.length, wasmWhitelist.length));
  renderAllowlistPanel();
}

export async function fetchHostAudit(): Promise<any> {
  if (isTauri) {
    const { invoke } = await import('@tauri-apps/api/core');
    return invoke('run_host_audit');
  }
  const eng = await ensureWasmEngine();
  return JSON.parse(eng.run_demo_host_audit());
}

export async function exportSecurityDossier(): Promise<void> {
  try {
    const audit = await fetchHostAudit();
    const now = new Date();
    const pad = (n: number) => String(n).padStart(2, '0');
    const stamp = `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
    const filename = `OVERSIGHT-dossier-${stamp}.html`;

    const al = getAllowlistEntries();
    const anomalies = getFilteredRows().filter((r) => r.is_anomaly).slice(0, 20);
    const anomalyRowsHtml = anomalies.length === 0
      ? `<tr><td colspan="5" style="color:#64748b;text-align:center;padding:16px;">No active anomalies recorded in current session.</td></tr>`
      : anomalies.map((a) => {
          const drv = (a.top_drivers || []).slice(0, 3)
            .map((d) => `${escapeHtml(d.label)} ${Math.round(d.pct)}% (${escapeHtml(d.direction)})`)
            .join(', ') || 'Nominal / Stage 1';
          return `<tr>
            <td>${escapeHtml(a.process_name)}</td>
            <td>${escapeHtml(a.dst)}:${Number(a.dport) || 0}</td>
            <td>${escapeHtml(a.stage)}</td>
            <td>${Number(a.mse || 0).toFixed(4)}</td>
            <td>${drv}</td>
          </tr>`;
        }).join('');

    const allowItems = [
      ...al.processes.map((p) => `<li>proc:${escapeHtml(p)}</li>`),
      ...al.ip_entries.map((ip) => `<li>ip:${escapeHtml(ip)}</li>`),
    ].join('') || '<li style="color:#64748b;">No deterministic allowlist entries configured.</li>';

    const modeLabel = escapeHtml(audit.mode || (isTauri ? 'DESKTOP LIVE' : 'WASM DEMO'));
    const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>OVERSIGHT v2 Security Dossier (${escapeHtml(stamp)})</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f8fafc; color: #0f172a; margin: 0; padding: 32px; line-height: 1.5; }
  .sheet { max-width: 960px; margin: 0 auto; background: #ffffff; border: 1px solid #cbd5e1; border-radius: 10px; padding: 28px 32px; }
  h1 { margin: 0 0 4px; font-size: 22px; letter-spacing: 0.02em; }
  .meta { color: #475569; font-size: 13px; margin-bottom: 24px; border-bottom: 1px solid #e2e8f0; padding-bottom: 14px; }
  h2 { font-size: 14px; text-transform: uppercase; letter-spacing: 0.06em; color: #0f766e; margin: 22px 0 10px; }
  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; }
  .card { border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; background: #f8fafc; }
  .card .k { font-size: 11px; color: #64748b; text-transform: uppercase; }
  .card .v { font-size: 18px; font-weight: 700; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { border-bottom: 1px solid #e2e8f0; text-align: left; padding: 8px 10px; vertical-align: top; }
  th { background: #f1f5f9; color: #334155; font-size: 11px; text-transform: uppercase; }
  ul { margin: 0; padding-left: 18px; font-size: 12px; }
  .foot { margin-top: 24px; font-size: 11px; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 12px; }
  @media print { body { background: #fff; padding: 0; } .sheet { border: none; border-radius: 0; } }
</style>
</head>
<body>
  <div class="sheet">
    <h1>OVERSIGHT v2 Security Dossier</h1>
    <div class="meta">Generated: ${escapeHtml(now.toISOString())} | Mode: ${modeLabel} | FireHOL Snapshot: 2026-12 (offline embedded baseline)</div>
    <h2>Host Security Posture</h2>
    <div class="grid">
      <div class="card"><div class="k">Posture Score</div><div class="v">${Number(audit.score) || 0}/100</div></div>
      <div class="card"><div class="k">Firewall (D/P/Pub)</div><div class="v">${audit.fw_domain ? 'ON' : 'OFF'}/${audit.fw_private ? 'ON' : 'OFF'}/${audit.fw_public ? 'ON' : 'OFF'}</div></div>
      <div class="card"><div class="k">UAC Status</div><div class="v">${audit.uac_enabled ? 'ENABLED' : 'OFF'}</div></div>
      <div class="card"><div class="k">Active Sockets</div><div class="v">${Number(audit.total_sockets) || 0}</div></div>
    </div>
    <h2>Top Recent Anomalies &amp; Per-Feature MSE Drivers</h2>
    <table>
      <thead><tr><th>Process</th><th>Destination</th><th>Stage</th><th>MSE</th><th>Top Drivers</th></tr></thead>
      <tbody>${anomalyRowsHtml}</tbody>
    </table>
    <h2>Deterministic Allowlist</h2>
    <ul>${allowItems}</ul>
    <div class="foot">Self-contained offline report generated locally by OVERSIGHT v2. Zero external network requests. Analyzes flow statistics only (no TLS payload or DNS query inspection).</div>
  </div>
</body>
</html>`;

    const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);

    (window as any).__LAST_DOSSIER_EXPORT__ = { filename, bytes: html.length, anomalies: anomalies.length };
    showSystemToast('DOSSIER EXPORTED', `Downloaded ${filename} (${Math.round(html.length / 1024)} KB).`, false);
  } catch (e) {
    showSystemToast('EXPORT FAILED', String(e), true);
  }
}

export function fetchWhitelist(): Promise<void> {
  return fetchWhitelistEntries()
    .then((entries) => {
      state.whitelist = entries;
      renderStreamList();
    })
    .catch(() => {});
}

export const _fmtTime = formatTimestampToTimeStr;

(window as any).triggerSimulatedAttack = (kind: string) => {
  document.getElementById('simulateDropdown')?.classList.remove('open');
  triggerSimulatedAttack(kind);
};
(window as any).toggleSimulateMenu = () => {
  document.getElementById('simulateDropdown')?.classList.toggle('open');
};
(window as any).hideToTray = () => hideToTray();
(window as any).blockIp30m = (ip: string) => blockIp30m(ip);
(window as any).retrainNormalFlow = (
  src: string,
  dst: string,
  dport: number,
  rawFeatures?: number[],
  processName?: string
) => retrainNormalFlow(src, dst, dport, rawFeatures, processName);
(window as any).exportSecurityDossier = () => exportSecurityDossier();
