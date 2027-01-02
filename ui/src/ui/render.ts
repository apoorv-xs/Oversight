/* ─── Render: Throttled DOM rendering ─── */

import { state } from '../state';
import { getWasmFlowTimeoutSeconds } from '../api';
import { checkIsLocalIp, checkIsLocalConnection, isProtectedLocalIp, escapeHtml, formatBytes } from '../utils';
import type { FlowEntry, StreamEvent } from '../types';
import { isFlowSelected, isStreamEventSelected } from './core';

/* ─── Stream List ─── */

let lastStreamRender = 0;
let streamTimeoutId: ReturnType<typeof setTimeout> | null = null;
let streamRenderPending = false;

export function renderStreamList(force = false): void {
  const now = Date.now();
  const timeSinceLastRender = now - lastStreamRender;
  const throttleDelay = 150;

  if (!force && timeSinceLastRender < throttleDelay) {
    if (!streamTimeoutId) {
      streamTimeoutId = setTimeout(() => {
        streamTimeoutId = null;
        renderStreamList();
      }, throttleDelay - timeSinceLastRender);
    }
    return;
  }
  if (streamTimeoutId) { clearTimeout(streamTimeoutId); streamTimeoutId = null; }
  lastStreamRender = now;
  if (streamRenderPending) return;
  streamRenderPending = true;

  requestAnimationFrame(() => {
    streamRenderPending = false;
    const listEl = document.getElementById('aiStreamList');
    if (!listEl) return;
    if (!state.streamEvents) state.streamEvents = [];

    const isUserLaptop = (_eventOrFlow: any): boolean => false;

    const leftAnomalies = document.getElementById('aiAnomalies');
    const barAnomEl = document.getElementById('barAnomalies');
    const barBlEl = document.getElementById('barBlocklist');
    const seenGroupKeys = new Set<string>();
    const activeAnoms: StreamEvent[] = [];
    for (const e of state.streamEvents) {
      if (!e.isAnomaly || e.isSafe || isUserLaptop(e)) continue;
      const gk = e.groupKey || `${e.process_name || e.src_host || e.src}|${e.dst}`;
      if (!seenGroupKeys.has(gk)) {
        seenGroupKeys.add(gk);
        activeAnoms.push(e);
      }
    }
    const blCount = activeAnoms.filter(e => e.stage === 'Stage 1' || e.is_blocklist).length;
    const aiCount = activeAnoms.length - blCount;
    if (leftAnomalies) {
      leftAnomalies.innerText = String(activeAnoms.length);
      leftAnomalies.style.color = activeAnoms.length > 0 ? 'var(--status-danger)' : 'var(--text-secondary)';
    }
    if (barAnomEl) barAnomEl.innerText = String(aiCount);
    if (barBlEl) barBlEl.innerText = String(blCount);

    const leftSafeFlows = document.getElementById('aiSafeFlows');
    if (leftSafeFlows) {
      const wc = (state.whitelist || []).length;
      leftSafeFlows.innerText = String(wc);
      leftSafeFlows.style.color = wc > 0 ? 'var(--status-safe)' : 'var(--text-secondary)';
    }

    if (!state.streamEvents.length) {
      const title = state.isCapturing ? 'MONITORING FLOWS' : 'ENGINE PAUSED';
      const sub = state.isCapturing ? 'WAITING FOR FIRST PACKET' : 'CLICK START ENGINE TO RESUME';
      listEl.innerHTML = `<div class="radar-empty-state"><div class="radar-sweep-scanner"></div><span class="radar-empty-title">${title}</span><span class="radar-empty-subtitle">${sub}</span></div>`;
    }

    const anomalyListEl = document.getElementById('anomalyStreamList');
    if (!anomalyListEl) return;

    // Pause card rebuild while user hovers/interacts inside anomaly list so clicks never detach.
    if (!force && (anomalyListEl.matches(':hover') || anomalyListEl.contains(document.activeElement))) {
      return;
    }

    if (state.upperLeftFilter === 'SAFE') {
      renderSafeView(anomalyListEl, isUserLaptop);
    } else {
      renderAnomalyView(anomalyListEl, isUserLaptop);
    }

    // Top processes aggregation (strictly deduped by process_name)
    const userStats: Record<string, any> = {};
    if (state.upperLeftFilter === 'SAFE') {
      for (const item of state.whitelist) {
        if (isUserLaptop(item)) continue;
        const procKey = String(item.src || 'unknown').toLowerCase();
        if (!userStats[procKey]) {
          userStats[procKey] = { src: item.src, host: item.src, packets: 0, anomalies: 0, maxLoss: 0, isSecured: true };
        }
        userStats[procKey].packets += 1;
      }
    } else {
      for (const ev of state.streamEvents) {
        if (isUserLaptop(ev)) continue;
        const label = ev.process_name || (ev.src_host && ev.src_host !== ev.src ? ev.src_host : ev.src);
        const procKey = String(label || 'unknown').toLowerCase();
        if (!userStats[procKey]) {
          userStats[procKey] = { src: ev.src, host: label, packets: 0, anomalies: 0, maxLoss: 0 };
        }
        userStats[procKey].packets += ev.hitCount || 1;
        if (ev.isAnomaly && !ev.isSafe) userStats[procKey].anomalies++;
        if (ev.reconstruction_error && ev.reconstruction_error > userStats[procKey].maxLoss) {
          userStats[procKey].maxLoss = ev.reconstruction_error;
        }
      }
    }

    let filteredUsers = Object.values(userStats).sort((a, b) => {
      if (b.anomalies !== a.anomalies) return b.anomalies - a.anomalies;
      return b.packets - a.packets;
    }).slice(0, 25);

    let rowsHtml = '';
    if (filteredUsers.length === 0) {
      rowsHtml = `<tr><td colspan="4" style="text-align:center;color:var(--text-tertiary);font-family:'Courier New',monospace;font-size:0.62rem;padding:15px 0;letter-spacing:0.5px;">NO ACTIVE PROCESSES</td></tr>`;
    } else {
      rowsHtml = filteredUsers.map(u => {
        const isThreat = u.anomalies > 0;
        const isLocked = state.lockedOnIp === u.src;
        const cls = `tactical-row ${isThreat ? 'is-threat' : ''} ${isLocked ? 'is-locked' : ''}`;
        let riskPct = isThreat ? Math.min(50 + (u.anomalies / u.packets) * 50, 100) : Math.min((u.maxLoss / 0.05) * 40, 40);
        const safeSrc = escapeHtml(u.src);
        const safeHost = escapeHtml(u.host);
        return `<tr class="${cls}" title="${safeSrc}" data-lock-src="${safeSrc}" style="cursor:pointer;${isLocked ? 'background:rgba(255,42,42,0.2);border-left:2px solid var(--status-danger);' : ''}">
          <td style="max-width:90px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${safeHost}</td>
          <td style="text-align:right;">${Number(u.packets) || 0}</td>
          <td style="text-align:right;font-weight:${isThreat ? 'bold' : 'normal'};">${Number(u.anomalies) || 0}</td>
          <td style="width:60px;"><div class="risk-bar-track"><div class="risk-bar-fill" style="width:${riskPct}%"></div></div></td>
        </tr>`;
      }).join('');
    }

    if (filteredUsers.length > 0) {
      listEl.innerHTML = `<table class="tactical-matrix-table"><thead><tr><th>Process</th><th style="text-align:right;">Pkts</th><th style="text-align:right;">Anom</th><th>Risk</th></tr></thead><tbody>${rowsHtml}</tbody></table>`;
      listEl.querySelectorAll<HTMLTableRowElement>('tr[data-lock-src]').forEach(tr => {
        tr.addEventListener('click', () => (window as any).toggleLockOn?.(tr.dataset.lockSrc || ''));
      });
    }
  });
}

function renderSafeView(container: HTMLElement, _isUserLaptop: (e: any) => boolean): void {
  const wl = state.whitelist || [];
  if (wl.length === 0) {
    container.innerHTML = `<div class="radar-empty-state"><span class="radar-empty-subtitle" style="font-family:'Courier New',monospace;font-size:0.75rem;color:rgba(255,255,255,0.4);text-transform:uppercase;">NO SECURED VECTORS</span></div>`;
    return;
  }
  container.innerHTML = wl.map((item, index) => {
    const id = `whitelist-${index}`;
    const safeSrc = escapeHtml(item.src);
    const safeDst = escapeHtml(item.dst);
    const safePort = Number(item.dport) || 0;
    const actionBtn = `<button class="btn-mark-safe danger" data-wl-src="${safeSrc}" data-wl-dst="${safeDst}" data-wl-port="${safePort}" style="font-size:0.6rem;padding:1px 4px;background:rgba(255,42,42,0.15);border-color:rgba(255,42,42,0.4);color:var(--status-danger);">UNSECURE</button>`;
    const isLocal = checkIsLocalConnection(item.src, item.dst);
    const localTag = isLocal ? `<span class="local-tag" style="font-size:0.66rem;color:var(--status-safe);border:1px solid rgba(0,230,118,0.4);padding:0 3px;border-radius:2px;margin-left:5px;font-weight:800;">LOCAL</span>` : '';
    return `<div id="stream-item-${id}" class="matrix-item is-safe" data-wl-select="${safeSrc}" style="cursor:pointer;">
      <div class="matrix-line" style="font-weight:700;opacity:0.7;"><span>&gt; EXCEPTION${localTag}</span><span>[SECURED]</span></div>
      <div class="matrix-line"><span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:100%;display:block;" title="${safeSrc} -&gt; ${safeDst}:${safePort}"><span style="opacity:0.6;">BYPASS@</span>${safeSrc} &rarr; ${safeDst}:${safePort}</span></div>
      <div class="matrix-line" style="margin-top:2px;"><span>RULE ESTABLISHED</span>${actionBtn}</div>
    </div>`;
  }).join('');
  container.querySelectorAll<HTMLDivElement>('[data-wl-select]').forEach(el => {
    el.addEventListener('click', () => (window as any).selectWhitelistItem?.(el.dataset.wlSelect || ''));
  });
  container.querySelectorAll<HTMLButtonElement>('button[data-wl-src]').forEach(btn => {
    btn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      (window as any).removeWhitelistEntry?.(btn.dataset.wlSrc || '', btn.dataset.wlDst || '', Number(btn.dataset.wlPort) || 0);
    });
  });
}

function renderAnomalyView(container: HTMLElement, isUserLaptop: (e: any) => boolean): void {
  const filtered = state.streamEvents.filter(e => { if (isUserLaptop(e)) return false; return e.isAnomaly && !e.isSafe; });
  if (filtered.length === 0) {
    container.innerHTML = `<div class="radar-empty-state"><span class="radar-empty-subtitle">NO EVENTS DETECTED</span></div>`;
    return;
  }
  container.innerHTML = filtered.map(event => {
    const isSel = isStreamEventSelected(event);
    let cls = 'matrix-item';
    let statusStr = '';
    let detailsLine = '';

    if (!event.isAnomaly) {
      cls += ` is-normal ${isSel ? 'is-selected' : ''}`;
      statusStr = '[OK]';
    } else if (event.isSafe) {
      cls += ` is-safe ${isSel ? 'is-selected' : ''}`;
      statusStr = '[SECURED]';
      const lossStr = event.reconstruction_error ? `L:${Number(event.reconstruction_error).toFixed(4)}` : '';
      if (lossStr) detailsLine = `<div class="matrix-line" style="margin-top:2px;"><span>${lossStr}</span></div>`;
    } else {
      cls += ` is-anomaly ${isSel ? 'is-selected' : ''}`;
      statusStr = '[BREACH]';
      const lossStr = event.reconstruction_error ? `L:${Number(event.reconstruction_error).toFixed(4)}` : '';
      const safeId = escapeHtml(event.id);
      const safeSrc = escapeHtml(event.src);
      const safeDst = escapeHtml(event.dst);
      const safePort = Number(event.dport) || 0;
      const safeProc = escapeHtml(event.process_name || '');
      const explainBtn = `<button class="btn-outline" data-ev-explain="${safeId}" style="font-size:0.66rem;padding:1px 5px;margin-right:3px;border-color:rgba(255,179,0,0.4);color:var(--status-warn);">EXPLAIN</button>`;
      const dstProtected = isProtectedLocalIp(event.dst);
      const blockBtn = dstProtected
        ? `<button class="btn-outline" disabled title="Protected local/LAN IP" style="font-size:0.66rem;padding:1px 4px;margin-right:3px;border-color:rgba(255,42,42,0.25);color:var(--status-danger);opacity:0.35;cursor:not-allowed;">BLOCK 30M</button>`
        : `<button class="btn-outline" data-ev-block="${safeDst}" style="font-size:0.66rem;padding:1px 4px;margin-right:3px;border-color:rgba(255,42,42,0.5);color:var(--status-danger);">BLOCK 30M</button>`;
      const actionBtn = `<button class="btn-mark-safe" data-ev-normal="${safeId}" data-ev-src="${safeSrc}" data-ev-dst="${safeDst}" data-ev-port="${safePort}" data-ev-proc="${safeProc}" style="font-size:0.66rem;padding:1px 4px;">MARK NORMAL</button>`;
      detailsLine = `<div class="matrix-line" style="margin-top:2px;"><span>${lossStr}</span><div>${explainBtn}${blockBtn}${actionBtn}</div></div>`;
    }

    const srcDisplay = escapeHtml(event.src_host && event.src_host !== event.src ? event.src_host : event.src);
    const procBadge = event.process_name ? `<span class="proc-badge">${escapeHtml(event.process_name)}</span>` : '';
    const linePrefix = event.process_name ? procBadge : srcDisplay;
    const dstDisplay = escapeHtml(event.dst_host && event.dst_host !== event.dst ? event.dst_host : event.dst);
    const safeIdAttr = escapeHtml(event.id);
    const safeTime = escapeHtml(event.time);
    const safePortNum = Number(event.dport) || 0;
    const uniquePorts = event.ports && event.ports.length > 0 ? event.ports : [safePortNum];
    const portSuffix = uniquePorts.length > 1 ? ` (${uniquePorts.length} ports)` : `:${safePortNum}`;
    const isLocal = checkIsLocalConnection(event.src, event.dst);
    let localTag = '';
    if (isLocal) {
      let tagColor = 'var(--text-secondary)';
      let tagBorder = 'rgba(255,255,255,0.2)';
      if (event.isSafe) { tagColor = 'var(--status-safe)'; tagBorder = 'rgba(0,230,118,0.4)'; }
      else if (event.isAnomaly) { tagColor = 'var(--status-danger)'; tagBorder = 'rgba(255,42,42,0.4)'; }
      localTag = `<span class="local-tag" style="font-size:0.66rem;color:${tagColor};border:1px solid ${tagBorder};padding:0 3px;border-radius:2px;margin-left:5px;font-weight:800;">LOCAL</span>`;
    }

    // Mini explainability tags if top deviations exist
    let devBadges = '';
    if (event.top_deviations && event.top_deviations.length > 0 && event.isAnomaly && !event.isSafe) {
      devBadges = `<div style="display:flex;gap:4px;flex-wrap:wrap;margin-top:3px;">` +
        event.top_deviations.slice(0, 3).map(d =>
          `<span style="font-size:0.66rem;font-family:var(--font-mono);background:rgba(255,42,42,0.12);border:1px solid rgba(255,42,42,0.35);color:rgba(255,100,100,0.95);padding:0 3px;border-radius:2px;">${escapeHtml(d.feature)} ${Math.round(d.contribution_pct)}%</span>`
        ).join('') + `</div>`;
    }

    const hitCount = event.hitCount || 1;
    const peakMseVal = Number(event.peakMse || event.reconstruction_error || 0).toFixed(2);
    const groupBadge = hitCount > 1
      ? `<span class="group-hit-pill" style="font-size:0.62rem;font-family:var(--font-mono);font-weight:700;color:#ffb300;background:rgba(255,179,0,0.14);border:1px solid rgba(255,179,0,0.42);padding:0 5px;border-radius:999px;margin-right:4px;white-space:nowrap;">${escapeHtml(`x${hitCount}`)} ${escapeHtml(`Peak L:${peakMseVal}`)}</span>`
      : '';

    return `<div id="stream-item-${safeIdAttr}" class="${cls.trim()}" data-ev-select="${safeIdAttr}">
      <div class="matrix-line" style="font-weight:700;opacity:0.7;"><span>&gt; ${safeTime}${localTag}</span><span style="display:inline-flex;align-items:center;gap:2px;flex-shrink:0;">${groupBadge}${statusStr}</span></div>
      <div class="matrix-line"><span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:100%;display:block;" title="${escapeHtml(event.process_name || (event.src_host && event.src_host !== event.src ? event.src_host : event.src))} -&gt; ${dstDisplay}${escapeHtml(portSuffix)}">${linePrefix} &rarr; ${dstDisplay}${escapeHtml(portSuffix)}</span></div>
      ${devBadges}
      ${detailsLine}
    </div>`;
  }).join('');
  container.querySelectorAll<HTMLDivElement>('[data-ev-select]').forEach(el => {
    el.addEventListener('click', () => (window as any).selectStreamEvent?.(el.dataset.evSelect || ''));
  });
  container.querySelectorAll<HTMLButtonElement>('button[data-ev-explain]').forEach(btn => {
    btn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      showExplainabilityModal(btn.dataset.evExplain || '');
    });
  });
  container.querySelectorAll<HTMLButtonElement>('button[data-ev-block]').forEach(btn => {
    btn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      (window as any).blockIp30m?.(btn.dataset.evBlock || '');
    });
  });
  container.querySelectorAll<HTMLButtonElement>('button[data-ev-normal]').forEach(btn => {
    btn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      const evId = btn.dataset.evNormal || '';
      const src = btn.dataset.evSrc || '';
      const dst = btn.dataset.evDst || '';
      const port = Number(btn.dataset.evPort) || 0;
      const proc = btn.dataset.evProc || '';
      const evObj = state.streamEvents?.find(e => e.id === evId);
      if (typeof (window as any).markNormalUnified === 'function') {
        (window as any).markNormalUnified(src, dst, port, proc || evObj?.process_name || '');
      } else {
        (window as any).retrainNormalFlow?.(src, dst, port, evObj?.raw_features || undefined, proc || evObj?.process_name || undefined);
      }
      (window as any).markStreamEventSafe?.(evId);
    });
  });
}

export function showExplainabilityModal(eventId: string): void {
  const overlay = document.getElementById('explainabilityOverlay');
  const body = document.getElementById('explainabilityBody');
  const btnWhitelist = document.getElementById('btnExplainWhitelist');
  if (!overlay || !body) return;

  const event = state.streamEvents?.find(e => e.id === eventId);
  if (!event) return;

  const srcDisplay = event.src_host && event.src_host !== event.src ? `${event.src_host} (${event.src})` : event.src;
  const dstDisplay = event.dst_host && event.dst_host !== event.dst ? `${event.dst_host} (${event.dst})` : event.dst;
  const errorVal = event.reconstruction_error ? Number(event.reconstruction_error).toFixed(5) : '0.00000';
  const liveThresh = state.adaptive?.model_threshold ? Number(state.adaptive.model_threshold) : 0;
  const thresholdVal = liveThresh > 0 ? liveThresh.toFixed(5) : 'N/A';
  const ratio = liveThresh > 0 ? (Number(event.reconstruction_error || 0) / liveThresh).toFixed(1) : 'N/A';

  const featureLabels: Record<string, string> = {
    'dur': 'Flow Duration',
    'spkts': 'Source Outbound Packets',
    'dpkts': 'Destination Inbound Packets',
    'sbytes': 'Source Outbound Volume',
    'dbytes': 'Destination Inbound Volume',
    'rate': 'Packet Transmission Rate',
    'sttl': 'Source TTL (Hop Delta)',
    'dttl': 'Destination TTL (Hop Delta)',
    'sload': 'Source Bandwidth Load',
    'dload': 'Destination Bandwidth Load',
    'swin': 'Source TCP Window Size',
    'dwin': 'Destination TCP Window Size',
    'smean': 'Source Mean Packet Size',
    'dmean': 'Destination Mean Packet Size'
  };

  const formatObservedValue = (feature: string, val: any): string => {
    if (val === undefined || val === null) return 'N/A';
    const num = typeof val === 'number' ? val : parseFloat(val);
    if (isNaN(num)) return String(val);

    switch (feature) {
      case 'dur':
        return num < 1 ? `${(num * 1000).toFixed(1)} ms` : `${num.toFixed(2)} s`;
      case 'sbytes':
      case 'dbytes':
        return formatBytes(num);
      case 'rate':
        return `${num.toFixed(2)} pkts/s`;
      case 'sload':
      case 'dload':
        return num > 1000000 ? `${(num / 1000000).toFixed(2)} Mbps` : `${(num / 1000).toFixed(1)} Kbps`;
      case 'sttl':
      case 'dttl':
        return `${Math.round(num)} hops`;
      case 'spkts':
      case 'dpkts':
        return `${Math.round(num).toLocaleString()} pkts`;
      case 'smean':
      case 'dmean':
        return `${num.toFixed(1)} bytes/pkt`;
      case 'swin':
      case 'dwin':
        return `${Math.round(num).toLocaleString()} bytes`;
      default:
        return num % 1 !== 0 ? num.toFixed(2) : num.toLocaleString();
    }
  };

  const topDevs = event.top_deviations || [];
  const topDrivers = event.top_drivers || [];
  const isBlocklistHit = event.stage === 'Stage 1' || Boolean(event.is_blocklist);

  let barsHtml = '';
  if (isBlocklistHit) {
    barsHtml += `<div style="background: rgba(255,42,42,0.08); border: 1px solid rgba(255,42,42,0.35); border-radius: 8px; padding: 10px 14px; margin-bottom: 10px; font-size: 0.76rem; color: #ff8a80; font-weight: 600;">Matched FireHOL Level 1 threat blocklist</div>`;
  }
  if (topDrivers.length > 0) {
    barsHtml += topDrivers.slice(0, 5).map((drv, i) => {
      const pct = Math.min(Math.max(Number(drv.pct) || 0, 4), 100);
      const isTop1 = i === 0;
      const dirLabel = escapeHtml(drv.direction || 'high');
      const dirColor = drv.direction === 'low' ? '#38bdf8' : 'var(--status-danger)';
      return `
        <div style="background: rgba(255,255,255,0.02); border: 1px solid rgba(255,255,255,0.05); border-radius: 8px; padding: 10px 14px; margin-bottom: 8px; display: flex; flex-direction: column; gap: 6px;">
          <div style="display: flex; justify-content: space-between; align-items: center;">
            <div style="display: flex; align-items: center; gap: 8px;">
              <span style="font-size: 0.78rem; font-weight: 600; color: #ffffff;">${escapeHtml(drv.label)}</span>
              <span style="font-family: var(--font-mono); font-size: 0.68rem; font-weight: 700; color: ${dirColor}; text-transform: uppercase;">${dirLabel}</span>
            </div>
            <span style="font-family: var(--font-mono); font-size: 0.72rem; font-weight: 700; color: ${isTop1 ? 'var(--status-danger)' : 'var(--status-warn)'}; background: ${isTop1 ? 'rgba(255,42,42,0.15)' : 'rgba(255,179,0,0.12)'}; padding: 2px 8px; border-radius: 4px;">${Math.round(Number(drv.pct) || 0)}%</span>
          </div>
          <div style="width: 100%; height: 6px; background: rgba(255,255,255,0.06); border-radius: 3px; overflow: hidden;">
            <div style="width: ${pct}%; height: 100%; background: ${isTop1 ? 'linear-gradient(90deg, #ff9100, #ff2a2a)' : 'linear-gradient(90deg, #ffb300, #ff7043)'}; border-radius: 3px;"></div>
          </div>
        </div>`;
    }).join('');
  } else if (topDevs.length > 0) {
    barsHtml += topDevs.map((dev, i) => {
      const label = featureLabels[dev.feature] || dev.feature;
      const pct = Math.min(Math.max(dev.contribution_pct, 4), 100);
      const isTop1 = i === 0;
      const formattedVal = formatObservedValue(dev.feature, dev.raw_value);

      return `
        <div style="background: rgba(255,255,255,0.02); border: 1px solid rgba(255,255,255,0.05); border-radius: 8px; padding: 10px 14px; margin-bottom: 8px; display: flex; flex-direction: column; gap: 6px;">
          <div style="display: flex; justify-content: space-between; align-items: center;">
            <div style="display: flex; align-items: center; gap: 8px;">
              <span style="font-family: var(--font-mono); font-size: 0.76rem; font-weight: 700; color: #ffffff; background: rgba(255,255,255,0.08); padding: 2px 7px; border-radius: 4px;">${dev.feature}</span>
              <span style="font-size: 0.75rem; color: var(--text-secondary);">${label}</span>
            </div>
            <div style="display: flex; align-items: center; gap: 8px;">
              <span style="font-family: var(--font-mono); font-size: 0.72rem; color: var(--text-tertiary);">MSE: ${dev.mse.toFixed(5)}</span>
              <span style="font-family: var(--font-mono); font-size: 0.72rem; font-weight: 700; color: ${isTop1 ? 'var(--status-danger)' : 'var(--status-warn)'}; background: ${isTop1 ? 'rgba(255,42,42,0.15)' : 'rgba(255,179,0,0.12)'}; padding: 2px 8px; border-radius: 4px;">${dev.contribution_pct}%</span>
            </div>
          </div>

          <div style="width: 100%; height: 6px; background: rgba(255,255,255,0.06); border-radius: 3px; overflow: hidden;">
            <div style="width: ${pct}%; height: 100%; background: ${isTop1 ? 'linear-gradient(90deg, #ff9100, #ff2a2a)' : 'linear-gradient(90deg, #ffb300, #ff7043)'}; border-radius: 3px; box-shadow: 0 0 8px rgba(255, 42, 42, 0.4);"></div>
          </div>

          <div style="display: flex; justify-content: space-between; font-size: 0.7rem; color: var(--text-tertiary);">
            <span>Observed Metric</span>
            <span style="font-family: var(--font-mono); color: #ffffff; font-weight: 600;">${formattedVal}</span>
          </div>
        </div>`;
    }).join('');
  } else if (!isBlocklistHit) {
    barsHtml = `<div style="font-size:0.75rem;color:var(--text-tertiary);text-align:center;padding:20px 0;">Anomaly flagged via Threat Intel Blocklist or legacy statistical threshold.</div>`;
  }

  body.innerHTML = `
    <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px; background: rgba(0,0,0,0.3); border: 1px solid rgba(255,255,255,0.06); border-radius: 8px; padding: 12px 14px;">
      <div>
        <div style="font-size: 0.65rem; color: var(--text-tertiary); text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 2px;">Source Host</div>
        <div style="font-size: 0.8rem; color: #ffffff; font-family: var(--font-mono); font-weight: 600; word-break: break-all;">${escapeHtml(srcDisplay)}</div>
      </div>
      <div>
        <div style="font-size: 0.65rem; color: var(--text-tertiary); text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 2px;">Target Host & Port</div>
        <div style="font-size: 0.8rem; color: #ffffff; font-family: var(--font-mono); font-weight: 600; word-break: break-all;">${escapeHtml(dstDisplay)}:${Number(event.dport) || 0}</div>
      </div>
      <div style="border-top: 1px solid rgba(255,255,255,0.06); padding-top: 8px;">
        <div style="font-size: 0.65rem; color: var(--text-tertiary); text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 2px;">Inference MSE Loss</div>
        <div style="font-size: 0.88rem; color: var(--status-danger); font-family: var(--font-mono); font-weight: 700;">${errorVal} <span style="font-size: 0.68rem; color: var(--status-warn); font-weight: 500;">(${ratio}x above boundary)</span></div>
      </div>
      <div style="border-top: 1px solid rgba(255,255,255,0.06); padding-top: 8px;">
        <div style="font-size: 0.65rem; color: var(--text-tertiary); text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 2px;">Decision Boundary</div>
        <div style="font-size: 0.88rem; color: var(--status-safe); font-family: var(--font-mono); font-weight: 700;">${thresholdVal} <span style="font-size: 0.68rem; color: var(--text-secondary); font-weight: 500;">[${(state.adaptive?.sensitivity_preset || 'BALANCED').toUpperCase()}]</span></div>
      </div>
    </div>

    <div>
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
        <span style="font-size: 0.72rem; font-weight: 700; color: var(--text-secondary); text-transform: uppercase; letter-spacing: 0.08em;">Offending Feature Vector Decomposition</span>
        <span style="font-size: 0.65rem; color: var(--text-tertiary);">Ranked by squared reconstruction error</span>
      </div>
      ${barsHtml}
    </div>
  `;


  if (btnWhitelist) {
    btnWhitelist.onclick = () => {
      import('./notifications').then(m => {
        m.markStreamEventSafe(event.id);
        closeExplainabilityModal();
      });
    };
  }

  overlay.classList.add('active');
}
(window as any).showExplainabilityModal = showExplainabilityModal;

export function closeExplainabilityModal(): void {
  const overlay = document.getElementById('explainabilityOverlay');
  if (overlay) overlay.classList.remove('active');
}
(window as any).closeExplainabilityModal = closeExplainabilityModal;


/* ─── Active Flows Radar ─── */

let renderPending = false;
let lastActiveFlowsRender = 0;
let activeFlowsTimeoutId: ReturnType<typeof setTimeout> | null = null;

export function renderActiveFlowsList(): void {
  const now = Date.now();
  const timeSinceLastRender = now - lastActiveFlowsRender;
  const throttleDelay = 150;

  if (timeSinceLastRender < throttleDelay) {
    if (!activeFlowsTimeoutId) {
      activeFlowsTimeoutId = setTimeout(() => {
        activeFlowsTimeoutId = null;
        renderActiveFlowsList();
      }, throttleDelay - timeSinceLastRender);
    }
    return;
  }
  if (activeFlowsTimeoutId) { clearTimeout(activeFlowsTimeoutId); activeFlowsTimeoutId = null; }
  lastActiveFlowsRender = now;
  if (renderPending) return;
  renderPending = true;

  requestAnimationFrame(() => {
    renderPending = false;
    const listEl = document.getElementById('activeFlowsList');
    if (!listEl) return;

    const now = Date.now();
    const ttlMs = (getWasmFlowTimeoutSeconds() || 5) * 1000;
    state.recentFlows = state.recentFlows.filter(f => {
      const sel = isFlowSelected(f);
      return (now - f.lastSeen) < ttlMs || sel;
    });

    let displayFlows = state.recentFlows;
    if (state.rightPanelFilter === 'EXTERNAL') displayFlows = displayFlows.filter(f => !checkIsLocalConnection(f.src, f.dst));
    if (state.rightPanelFilter === 'LOCAL') displayFlows = displayFlows.filter(f => checkIsLocalConnection(f.src, f.dst));

    const countEl = document.getElementById('activeFlowsCount');
    const barFlows = document.getElementById('barFlows');
    if (countEl) {
      countEl.innerText =
        state.rightPanelFilter === 'ALL'
          ? String(displayFlows.length)
          : `${displayFlows.length}/${state.recentFlows.length}`;
    }
    if (barFlows) barFlows.innerText = String(state.recentFlows.length);

    let scopeEl = listEl.querySelector('.cyber-radar-scope') as HTMLElement | null;
    if (!scopeEl) {
      listEl.innerHTML = `<div class="radar-hud-wrapper"><div class="radar-status-label"><span class="radar-pulse-indicator"></span>ACTIVE RADAR TELEMETRY</div>
        <div class="cyber-radar-scope"><div class="cyber-radar-grid"></div><div class="cyber-radar-sweep"></div><div class="cyber-radar-center"></div>
        <div id="radarBlipsContainer"></div><div class="radar-standby-overlay"><span class="radar-empty-title">SYSTEM SECURE</span><span class="radar-empty-subtitle">NO ACTIVE CONNECTIONS</span></div></div>
        <div class="cyber-radar-legend"><div style="color:var(--status-safe);"><span style="display:inline-block;width:6px;height:6px;background:var(--status-safe);border-radius:50%;margin-right:4px;"></span>Safe</div>
        <div style="color:var(--status-danger);"><span style="display:inline-block;width:6px;height:6px;background:var(--status-danger);border-radius:50%;margin-right:4px;"></span>Threat</div></div></div>`;
      scopeEl = listEl.querySelector('.cyber-radar-scope') as HTMLElement;
    }

    const blipsContainer = scopeEl.querySelector('#radarBlipsContainer') as HTMLElement | null;
    const standbyOverlay = scopeEl.querySelector('.radar-standby-overlay') as HTMLElement | null;
    const legendEl = listEl.querySelector('.cyber-radar-legend') as HTMLElement | null;

    if (displayFlows.length === 0) {
      if (blipsContainer) blipsContainer.innerHTML = '';
      if (standbyOverlay) standbyOverlay.classList.add('is-active');
      if (legendEl) legendEl.style.opacity = '0.5';
    } else {
      if (standbyOverlay) standbyOverlay.classList.remove('is-active');
      if (legendEl) legendEl.style.opacity = '1';

      const blipsHtml = displayFlows.map(f => {
        let top = 50, left = 50;
        const hash = Array.from(`${f.src}:${f.dst}:${f.dport}`).reduce((acc, char) => acc + char.charCodeAt(0), 0);
        const angle = (hash % 360) * Math.PI / 180;
        const isLocal = checkIsLocalConnection(f.src, f.dst);
        if (!isLocal) { const dist = 20 + (hash % 25); top = 50 - (Math.sin(angle) * dist); left = 50 + (Math.cos(angle) * dist); }
        else { const dist = 8 + (hash % 14); top = 50 - (Math.sin(angle) * dist); left = 50 + (Math.cos(angle) * dist); }
        const isSel = isFlowSelected(f);
        const cls = `radar-blip ${f.isAnomaly ? 'is-anomaly' : ''} ${isSel ? 'is-selected' : ''}`.trim();
        const size = f.isAnomaly ? 8 : 5;
        return `<div class="${cls}" style="top:${top}%;left:${left}%;width:${size}px;height:${size}px;" title="${escapeHtml(f.src)} -&gt; ${escapeHtml(f.dst)}:${Number(f.dport) || 0}" data-flow-id="${escapeHtml(f.id)}">${f.isAnomaly ? '<div class="radar-blip-ring"></div>' : ''}</div>`;
      }).join('');
      if (blipsContainer) {
        blipsContainer.innerHTML = blipsHtml;
        blipsContainer.querySelectorAll<HTMLDivElement>('[data-flow-id]').forEach(el => {
          el.addEventListener('click', () => (window as any).selectFlow?.(el.dataset.flowId || ''));
        });
      }
    }
    updatePanelDots();
  });
}

/* ─── Panel Dots ─── */

export function updatePanelDots(): void {
  const leftDot = document.getElementById('leftPanelDot');
  if (leftDot) {
    const hasAnomaly = state.streamEvents ? state.streamEvents.some(e => e.isAnomaly && !e.isSafe) : false;
    leftDot.classList.toggle('has-anomaly', hasAnomaly);
  }

  const rightDot = document.getElementById('rightPanelDot');
  const rightPanelHasAnomaly = state.recentFlows.some(f => f.isAnomaly);
  if (rightDot) rightDot.classList.toggle('has-anomaly', rightPanelHasAnomaly);

  const aiAnomalies = document.getElementById('aiAnomalies');
  if (aiAnomalies) aiAnomalies.classList.toggle('danger', (parseInt(aiAnomalies.innerText) || 0) > 0);

  const activeFlowsCount = document.getElementById('activeFlowsCount');
  if (activeFlowsCount) activeFlowsCount.classList.toggle('danger', rightPanelHasAnomaly);

  const barFlows = document.getElementById('barFlows');
  if (barFlows) barFlows.classList.toggle('danger', rightPanelHasAnomaly);

  const barAnomalies = document.getElementById('barAnomalies');
  if (barAnomalies) barAnomalies.classList.toggle('danger', (parseInt(barAnomalies.innerText) || 0) > 0);

  const barBlocklist = document.getElementById('barBlocklist');
  if (barBlocklist) barBlocklist.classList.toggle('danger', (parseInt(barBlocklist.innerText) || 0) > 0);
}

/* ─── Notification List ─── */

export function renderNotificationList(): void {
  const list = document.getElementById('notifList');
  if (!list) return;

  list.innerHTML = state.notificationHistory.length === 0
    ? '<div class="notif-empty">No alerts recorded yet.</div>'
    : state.notificationHistory.map(n =>
      `<div class="notif-item" data-notif-id="${escapeHtml(n.id)}" style="cursor:pointer;" title="Click to view on 3D Globe">
        <div class="notif-time">${escapeHtml(n.time)}</div>
        <div class="notif-title" style="display:flex;align-items:center;justify-content:space-between;">
          <span>${escapeHtml(n.title)}</span>
          <span class="locate-arc-badge" style="font-size:0.66rem;color:var(--status-danger);border:1px solid rgba(255,42,42,0.4);padding:1px 4px;border-radius:2px;text-transform:uppercase;">Locate Arc</span>
        </div>
        <div class="notif-desc">${escapeHtml(n.desc)}</div>
      </div>`).join('');
  list.querySelectorAll<HTMLDivElement>('[data-notif-id]').forEach(el => {
    el.addEventListener('click', () => (window as any).selectNotification?.(el.dataset.notifId || ''));
  });
}
