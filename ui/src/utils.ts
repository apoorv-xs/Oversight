import { state } from './state';
import type { GlobeArc, FlowEntry, StreamEvent } from './types';

export function nowTimeStr(): string {
  return new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export function formatTimestampToTimeStr(isoString: string | undefined): string {
  try {
    if (!isoString) return nowTimeStr();
    const raw = String(isoString).trim();
    if (!raw) return nowTimeStr();
    // Handle numeric Unix epoch ms/s strings from Rust backend
    const d = /^\d+$/.test(raw)
      ? new Date(raw.length <= 10 ? Number(raw) * 1000 : Number(raw))
      : new Date(raw);
    if (isNaN(d.getTime()) || d.getFullYear() < 2000) return nowTimeStr();
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  } catch {
    return nowTimeStr();
  }
}

export function makeId(): string {
  return `flow-${Date.now()}-${Math.floor(Math.random() * 1000)}`;
}

export function alertTitle(data: { alert_type?: string; stage?: string; is_blocklist?: boolean }): string {
  if (
    data.is_blocklist ||
    data.stage === 'Stage 1' ||
    data.alert_type === 'Threat Intelligence Blocklist' ||
    (data.alert_type && data.alert_type.includes('Known Malicious'))
  ) {
    return 'Known Malicious IP (Stage 1)';
  }
  return 'AI Behavioral Anomaly (Stage 2)';
}

/** Returns only the arcs that should appear on the globe (filtered by type & lock-on). */
export function getGlobalArcs(): GlobeArc[] {
  let arcs = state.activeArcs;

  if (state.rightPanelFilter === 'EXTERNAL') {
    arcs = arcs.filter(a => !a.isLocal);
  } else if (state.rightPanelFilter === 'LOCAL') {
    arcs = arcs.filter(a => a.isLocal);
  }

  if (state.lockedOnIp) {
    arcs = arcs.filter(a => a.src === state.lockedOnIp || a.dst === state.lockedOnIp);
  }
  return arcs;
}

interface Endpoints {
  src: string;
  dst: string;
  dport: number;
}

/** Resolves the endpoints of the currently selected flow or stream event. */
export function getSelectedFlowEndpoints(): Endpoints | null {
  if (!state.selectedFlowId) return null;

  if (state.selectedFlowId.startsWith('stream-')) {
    const event = state.streamEvents?.find(e => e.id === state.selectedFlowId);
    if (event) {
      return { src: event.src, dst: event.dst, dport: event.dport };
    }
  } else if (state.selectedFlowId.startsWith('flow-')) {
    const flow = state.recentFlows?.find(f => f.id === state.selectedFlowId);
    if (flow) {
      return { src: flow.src, dst: flow.dst, dport: flow.dport };
    }
  } else {
    const arc = state.activeArcs?.find(
      a => a.id === state.selectedFlowId || (a.flows && a.flows.some(f => f.id === state.selectedFlowId))
    );
    if (arc) {
      return { src: arc.src, dst: arc.dst, dport: arc.dport };
    }
  }
  return null;
}

/** Formats byte counts to human-readable strings. */
export function formatBytes(bytes: number): string {
  if (!bytes || bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
}

/** Determines if an IP is local (private, loopback, or link-local). */
export function checkIsLocalIp(ip: string): boolean {
  if (!ip) return false;
  const localIpRegex = /^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|127\.|169\.254\.|22[4-9]\.|23[0-9]\.|255\.255\.255\.255$|fe80:|fc00:|fd00:|ff00:|::1$|localhost$)/i;
  if (localIpRegex.test(ip)) return true;
  const ipStr = String(ip).toLowerCase();
  return ipStr.endsWith('.local') || ipStr.endsWith('.mcast.net');
}

/** Determines if both source and destination endpoints of a connection are local. */
export function checkIsLocalConnection(src: string, dst: string): boolean {
  return checkIsLocalIp(src) && checkIsLocalIp(dst);
}

/** Mirrors Rust anti-lockout guard for loopback, RFC1918, link-local, and CGNAT IPs. */
export function isProtectedLocalIp(ip: string): boolean {
  const s = (ip || '').trim().toLowerCase();
  if (!s) return true;
  if (s === '::1' || s === 'localhost' || s.startsWith('fe80:') || s.startsWith('fc00:') || s.startsWith('fd00:')) {
    return true;
  }
  const num = parseIpv4(s);
  if (num === null) return false;
  const a = (num >>> 24) & 0xff;
  const b = (num >>> 16) & 0xff;
  if (a === 127 || a === 10 || a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

/** Strictly escapes HTML special characters to prevent DOM XSS. */
export function escapeHtml(raw: unknown): string {
  return String(raw ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function parseIpv4(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    num = ((num << 8) | n) >>> 0;
  }
  return num >>> 0;
}

export function isValidIpv6(ip: string): boolean {
  const s = ip.trim();
  if (!s || s.includes(' ')) return false;
  if (!s.includes(':') || !/^[0-9a-fA-F:]+$/.test(s)) return false;
  const doubleColons = (s.match(/::/g) || []).length;
  if (doubleColons > 1) return false;
  const groups = s.split(':').filter((g) => g.length > 0);
  if (doubleColons === 1) return groups.length <= 7;
  return groups.length === 8 && groups.every((g) => g.length <= 4);
}

/** Strict validation for IPv4, IPv4 CIDR (/0-/32), IPv6, or IPv6 CIDR (/0-/128). */
export function isValidIpOrCidr(entry: string): boolean {
  const trimmed = entry.trim();
  if (!trimmed || trimmed.length > 64) return false;
  if (trimmed.includes('/')) {
    const slashParts = trimmed.split('/');
    if (slashParts.length !== 2) return false;
    const [ipPart, prefixPart] = slashParts;
    if (!/^\d{1,3}$/.test(prefixPart)) return false;
    const prefix = Number(prefixPart);
    if (parseIpv4(ipPart) !== null) return prefix >= 0 && prefix <= 32;
    if (isValidIpv6(ipPart)) return prefix >= 0 && prefix <= 128;
    return false;
  }
  return parseIpv4(trimmed) !== null || isValidIpv6(trimmed);
}

/** Real 32-bit IPv4 CIDR bitmask match (plus exact IPv4/IPv6 equality). */
export function ipMatchesAllowlistEntry(ip: string, entry: string): boolean {
  const trimmed = entry.trim();
  if (!trimmed) return false;
  if (trimmed.includes('/')) {
    const [netStr, prefixStr] = trimmed.split('/');
    const prefix = Number(prefixStr);
    const ipNum = parseIpv4(ip);
    const netNum = parseIpv4(netStr);
    if (ipNum !== null && netNum !== null && prefix >= 0 && prefix <= 32) {
      const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
      return (ipNum & mask) >>> 0 === (netNum & mask) >>> 0;
    }
    return false;
  }
  return ip.trim().toLowerCase() === trimmed.toLowerCase();
}
