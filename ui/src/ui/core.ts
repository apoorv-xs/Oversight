/* ─── Core: Flow Tracking & Whitelist ─── */

import { fetchWhitelistEntries, getWasmFlowTimeoutSeconds } from '../api';
import { state } from '../state';
import { nowTimeStr, formatTimestampToTimeStr } from '../utils';
import type { FlowEntry, StreamEvent } from '../types';

let _latestScanData: any = null;

export function getLatestScanData(): any {
  return _latestScanData;
}

export function setLatestScanData(data: any): void {
  _latestScanData = data;
}

/* ─── Whitelist ─── */

export async function fetchWhitelist(): Promise<void> {
  try {
    const entries = await fetchWhitelistEntries();
    state.whitelist = entries || [];
    const leftSafeFlows = document.getElementById('aiSafeFlows');
    if (leftSafeFlows) leftSafeFlows.innerText = String(state.whitelist.length);
  } catch (e) {
    console.error("Failed to fetch whitelist:", e);
  }
}
(window as any).fetchWhitelist = fetchWhitelist;

(window as any).selectWhitelistItem = function (ip: string) {
  state.selectedFlowId = null;
  import('./notifications').then(m => m.toggleLockOn(ip));
};

/* ─── Flow Tracking ─── */

export function isFlowSelected(f: FlowEntry): boolean {
  if (!state.selectedFlowId) return false;
  if (state.selectedFlowId === f.id) return true;
  const target = getSelectedFlowEndpoints();
  if (target) return f.src === target.src && f.dst === target.dst && f.dport === target.dport;
  return false;
}

export function isStreamEventSelected(event: StreamEvent): boolean {
  if (!state.selectedFlowId) return false;
  if (state.selectedFlowId === event.id) return true;
  const target = getSelectedFlowEndpoints();
  if (target) return event.src === target.src && event.dst === target.dst && event.dport === target.dport;
  return false;
}

function getSelectedFlowEndpoints(): { src: string; dst: string; dport: number } | null {
  if (!state.selectedFlowId) return null;
  const f = state.recentFlows.find(f => f.id === state.selectedFlowId);
  if (f) return { src: f.src, dst: f.dst, dport: f.dport };
  const e = state.streamEvents?.find(e => e.id === state.selectedFlowId);
  if (e) return { src: e.src, dst: e.dst, dport: e.dport };
  return null;
}

export function trackFlow(data: { src: string; dst: string; dport: number; src_host?: string; dst_host?: string; geo?: any }, isAnomaly: boolean): void {
  const existingIndex = state.recentFlows.findIndex(f =>
    f.src === data.src && f.dst === data.dst && f.dport === data.dport
  );

  if (existingIndex !== -1) {
    const flow = state.recentFlows.splice(existingIndex, 1)[0];
    flow.time = nowTimeStr();
    flow.lastSeen = Date.now();
    if (isAnomaly) flow.isAnomaly = true;
    if (data.src_host) flow.src_host = data.src_host;
    if (data.dst_host) flow.dst_host = data.dst_host;
    state.recentFlows.unshift(flow);
  } else {
    state.recentFlows.unshift({
      id: `flow-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
      src: data.src,
      src_host: data.src_host,
      dst: data.dst,
      dst_host: data.dst_host,
      dport: data.dport,
      isAnomaly,
      time: nowTimeStr(),
      lastSeen: Date.now(),
      hasGeo: !!data.geo,
    });
  }

  if (state.recentFlows.length > 100) state.recentFlows.pop();
  import('./render').then(m => m.renderActiveFlowsList());
}

// Expire flows using live Flow Timeout slider setting unless selected
setInterval(() => {
  const now = Date.now();
  const ttlMs = (getWasmFlowTimeoutSeconds() || 5) * 1000;
  const initialLen = state.recentFlows.length;
  state.recentFlows = state.recentFlows.filter(f => {
    const sel = isFlowSelected(f);
    return (now - f.lastSeen) < ttlMs || sel;
  });
  if (state.recentFlows.length !== initialLen) {
    import('./render').then(m => m.renderActiveFlowsList());
  }
}, 1500);

export function prependToStream(data: any, isAnomaly: boolean): void {
  if (!state.streamEvents) state.streamEvents = [];
  state.streamEvents.unshift({
    id: `stream-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
    src: data.src,
    src_host: data.src_host,
    dst: data.dst,
    dst_host: data.dst_host,
    dport: data.dport,
    isAnomaly,
    isSafe: false,
    time: data.timestamp ? formatTimestampToTimeStr(data.timestamp) : nowTimeStr(),
    timestamp: data.timestamp || new Date().toISOString(),
    reconstruction_error: data.reconstruction_error || data.error || null,
    feature_contributions: data.feature_contributions || undefined,
    top_deviations: data.top_deviations || undefined,
    raw_features: data.raw_features || null,
  });
  if (state.streamEvents.length > 100) state.streamEvents.pop();
  import('./render').then(m => m.renderStreamList());
}

