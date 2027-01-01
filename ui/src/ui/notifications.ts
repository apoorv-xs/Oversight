/* ─── Notifications & Selection ─── */

import { state } from '../state';
import { nowTimeStr, alertTitle } from '../utils';
import { audio } from '../audio';
import { renderStreamList, renderActiveFlowsList, updatePanelDots, renderNotificationList } from './render';
import { addGlobeArc } from '../globe';
import { confidenceViz } from '../confidence';

/* ─── Toast ─── */

function enforceMaxToasts(container: HTMLElement): void {
  const activeToasts = Array.from(container.children).filter(child => !child.classList.contains('fade-out'));
  while (activeToasts.length >= 2) {
    const oldest = activeToasts.shift()!;
    oldest.classList.add('fade-out');
    setTimeout(() => oldest.remove(), 400);
  }
}

export function showSystemToast(title: string, message: string, isWarning = false): void {
  const container = document.getElementById('toastContainer');
  if (!container) return;
  enforceMaxToasts(container);

  const toast = document.createElement('div');
  toast.className = 'toast';
  if (isWarning) {
    toast.style.borderColor = 'var(--status-danger)';
    toast.style.boxShadow = '0 0 10px rgba(255, 42, 42, 0.2)';
  } else {
    toast.style.borderColor = 'var(--status-warn)';
    toast.style.boxShadow = '0 0 10px rgba(255, 179, 0, 0.2)';
  }
  toast.innerHTML = '';
  const header = document.createElement('div');
  header.className = 'toast-header';
  header.style.color = isWarning ? 'var(--status-danger)' : 'var(--status-warn)';
  header.innerHTML = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="margin-right:8px;"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`;
  header.appendChild(document.createTextNode(String(title ?? '')));

  const body = document.createElement('div');
  body.className = 'toast-body';
  body.style.fontSize = '0.68rem';
  body.style.lineHeight = '1.4';
  body.style.color = 'rgba(255,255,255,0.85)';
  body.style.paddingTop = '4px';
  body.textContent = String(message ?? '');

  toast.appendChild(header);
  toast.appendChild(body);
  container.appendChild(toast);
  setTimeout(() => { if (toast.parentNode) { toast.classList.add('fade-out'); setTimeout(() => toast.remove(), 400); } }, 8000);
}

export function showAnomalyToast(data: any): void {
  const container = document.getElementById('toastContainer');
  if (!container) return;
  enforceMaxToasts(container);

  const srcDisplay = data.src_host && data.src_host !== data.src ? `${data.src_host} (${data.src})` : data.src;
  const dstDisplay = data.dst_host && data.dst_host !== data.dst ? `${data.dst_host} (${data.dst})` : data.dst;

  const toast = document.createElement('div');
  toast.className = 'toast';
  toast.style.cursor = 'pointer';
  toast.title = 'Click to view on 3D Globe';
  const header = document.createElement('div');
  header.className = 'toast-header';
  header.innerHTML = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>`;
  header.appendChild(document.createTextNode(alertTitle(data)));

  const body = document.createElement('div');
  body.className = 'toast-body';
  const addLine = (label: string, val: string, br: boolean) => {
    const strong = document.createElement('strong');
    strong.textContent = label;
    body.appendChild(strong);
    body.appendChild(document.createTextNode(` ${val}`));
    if (br) body.appendChild(document.createElement('br'));
  };
  addLine('Source:', `${srcDisplay}:${data.sport}`, true);
  addLine('Target:', `${dstDisplay}:${data.dport}`, true);
  addLine('Severity:', `High (Err: ${parseFloat(data.reconstruction_error).toFixed(2)})`, false);

  toast.appendChild(header);
  toast.appendChild(body);

  toast.addEventListener('click', () => {
    toast.remove();
    addGlobeArc(data, true);
    const streamEvent = state.streamEvents?.find((e: StreamEvent) => e.src === data.src && e.dst === data.dst && e.dport === data.dport);
    if (streamEvent) {
      selectStreamEvent(streamEvent.id);
    } else {
      const targetId = `stream-${Date.now()}-${Math.floor(Math.random() * 1000)}`;
      if (!state.streamEvents) state.streamEvents = [];
      state.streamEvents.unshift({ id: targetId, src: data.src, src_host: data.src_host || data.src, dst: data.dst, dst_host: data.dst_host || data.dst, dport: data.dport, isAnomaly: true, isSafe: false, timestamp: data.timestamp || new Date().toISOString() });
      selectStreamEvent(targetId);
    }
  });

  container.appendChild(toast);
  setTimeout(() => { if (toast.parentNode) { toast.classList.add('fade-out'); setTimeout(() => toast.remove(), 400); } }, 5000);
}

/* ─── Notification History ─── */

export function addToNotificationHistory(data: any): void {
  const srcDisplay = data.src_host && data.src_host !== data.src ? `${data.src_host} (${data.src})` : data.src;
  const dstDisplay = data.dst_host && data.dst_host !== data.dst ? `${data.dst_host} (${data.dst})` : data.dst;
  const notifId = `notif-${Date.now()}-${Math.floor(Math.random() * 1000)}`;

  state.notificationHistory.unshift({ id: notifId, time: nowTimeStr(), title: alertTitle(data), desc: `Source: ${srcDisplay}:${data.sport} → Target: ${dstDisplay}:${data.dport}`, rawData: data });
  if (state.notificationHistory.length > 50) state.notificationHistory.pop();
  state.unreadCount++;
  updateBadge();
  renderNotificationList();
}

function updateBadge(): void {
  const badge = document.getElementById('notifBadge');
  if (!badge) return;
  if (state.unreadCount === 0) { badge.style.display = 'none'; }
  else { badge.style.display = 'block'; badge.innerText = state.unreadCount > 9 ? '9+' : String(state.unreadCount); }
}

(window as any).selectNotification = function (id: string) {
  const notif = state.notificationHistory.find(n => n.id === id);
  if (!notif?.rawData) return;
  const overlay = document.getElementById('notifOverlay');
  if (overlay) overlay.classList.remove('active');
  addGlobeArc(notif.rawData, true);
  const streamEvent = state.streamEvents?.find((e: StreamEvent) => e.src === notif.rawData.src && e.dst === notif.rawData.dst && e.dport === notif.rawData.dport);
  if (streamEvent) selectStreamEvent(streamEvent.id);
  else {
    const targetId = `stream-${Date.now()}-${Math.floor(Math.random() * 1000)}`;
    if (!state.streamEvents) state.streamEvents = [];
    state.streamEvents.unshift({ id: targetId, src: notif.rawData.src, src_host: notif.rawData.src_host || notif.rawData.src, dst: notif.rawData.dst, dst_host: notif.rawData.dst_host || notif.rawData.dst, dport: notif.rawData.dport, isAnomaly: true, isSafe: false, timestamp: notif.rawData.timestamp || new Date().toISOString() });
    selectStreamEvent(targetId);
  }
};

export function toggleNotificationOverlay(): void {
  const overlay = document.getElementById('notifOverlay');
  if (!overlay) return;
  overlay.classList.toggle('active');
  if (overlay.classList.contains('active')) { state.unreadCount = 0; updateBadge(); }
}
(window as any).toggleNotificationOverlay = toggleNotificationOverlay;

export function clearNotifications(): void {
  state.notificationHistory = [];
  state.unreadCount = 0;
  updateBadge();
  renderNotificationList();
}
(window as any).clearNotifications = clearNotifications;

/* ─── Selection & Lock ─── */

export function selectStreamEvent(id: string): void {
  if (state.streamEvents) {
    const event = state.streamEvents.find(e => e.id === id);
    if (event) {
      addGlobeArc(event, event.isAnomaly);
      selectFlow(id);
      return;
    }
  }
  selectFlow(id);
}
(window as any).selectStreamEvent = selectStreamEvent;

export function toggleLockOn(ip: string): void {
  if (state.lockedOnIp === ip) { state.lockedOnIp = null; }
  else { state.lockedOnIp = ip; state.justSelected = true; }
  const clearBtn = document.getElementById('btnClearSelection');
  if (clearBtn) clearBtn.style.display = (state.lockedOnIp || state.selectedFlowId) ? 'block' : 'none';
  renderStreamList();
  if (state.globeWorld) import('../globe').then(m => m.updateGlobeData());
}
(window as any).toggleLockOn = toggleLockOn;

(window as any).selectFlow = function (id: string) {
  state.selectedFlowId = id;
  state.justSelected = true;
  const clearBtn = document.getElementById('btnClearSelection');
  if (clearBtn) clearBtn.style.display = 'block';
  import('../globe').then(m => m.updateGlobeData());
  renderActiveFlowsList();
  renderStreamList();
};

export function selectFlow(id: string): void {
  state.selectedFlowId = id;
  state.justSelected = true;
  const clearBtn = document.getElementById('btnClearSelection');
  if (clearBtn) clearBtn.style.display = 'block';
  import('../globe').then(m => m.updateGlobeData());
  renderActiveFlowsList();
  renderStreamList();
}

(window as any).markStreamEventSafe = function (id: string) {
  const event = state.streamEvents?.find(e => e.id === id);
  if (event) {
    event.isSafe = true;
    renderStreamList();
  }
};

export function clearDashboardUi(): void {
  state.recentFlows = [];
  state.activeArcs = [];
  state.streamEvents = [];
  state.selectedFlowId = null;

  renderActiveFlowsList();
  renderStreamList();

  const anomalyEl = document.getElementById('aiAnomalies');
  if (anomalyEl) anomalyEl.innerText = '0';
  const barAnomalies = document.getElementById('barAnomalies');
  if (barAnomalies) barAnomalies.innerText = '0';
  const barPackets = document.getElementById('barPackets');
  if (barPackets) barPackets.innerText = '0';
  const barFlows = document.getElementById('barFlows');
  if (barFlows) barFlows.innerText = '0';

  if (state.globeWorld) {
    state.globeWorld.arcsData([]);
    state.globeWorld.labelsData([]);
    state.globeWorld.ringsData([]);
  }

  if (confidenceViz) confidenceViz.particles = [];
  updatePanelDots();
}
(window as any).clearDashboardUi = clearDashboardUi;
