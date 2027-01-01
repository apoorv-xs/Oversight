/* Searchable Connections & Alerts Table + Model/Firewall Safety Drawer */

import { state } from '../state';
import {
  isTauri,
  retrainNormalFlow,
  blockIp30m,
  undoLastRetrain,
  resetBaselineDataset,
  emergencyUnblockAll,
  addAllowlistEntry,
  removeAllowlistEntry,
  getAllowlistEntries,
} from '../api';

export interface TableDriver {
  label: string;
  pct: number;
  direction: string;
}

export interface TableRow {
  id: string;
  timeMs: number;
  timeStr: string;
  process_name: string;
  src: string;
  dst: string;
  city: string;
  country: string;
  dport: number;
  proto: number;
  mse: number;
  stage: string;
  is_anomaly: boolean;
  is_allowlisted: boolean;
  hit_count: number;
  peak_mse: number;
  top_drivers: TableDriver[];
  raw_features: number[];
}

const MAX_TABLE_ROWS = 500;
const rows: TableRow[] = [];
let searchQuery = '';
let filterMode: 'all' | 'alerts' | 'allowlisted' = 'all';
let sortKey: 'timeMs' | 'mse' | 'hit_count' = 'timeMs';
let sortAsc = false;
let drawerOpen = false;

export function pushTableRow(row: TableRow): void {
  const existing = rows.find(
    (r) => r.process_name === row.process_name && r.dst === row.dst && r.dport === row.dport
  );
  if (existing) {
    existing.timeMs = row.timeMs;
    existing.timeStr = row.timeStr;
    existing.mse = row.mse;
    existing.peak_mse = Math.max(existing.peak_mse, row.peak_mse);
    existing.hit_count = Math.max(existing.hit_count + 1, row.hit_count);
    existing.is_anomaly = row.is_anomaly;
    existing.is_allowlisted = row.is_allowlisted;
    if (row.top_drivers.length > 0) existing.top_drivers = row.top_drivers;
  } else {
    rows.unshift(row);
    if (rows.length > MAX_TABLE_ROWS) {
      rows.length = MAX_TABLE_ROWS;
    }
  }
  if (drawerOpen) renderTableView();
}

export function getFilteredRows(): TableRow[] {
  const q = searchQuery.trim().toLowerCase();
  const filtered = rows.filter((r) => {
    if (filterMode === 'alerts' && !r.is_anomaly) return false;
    if (filterMode === 'allowlisted' && !r.is_allowlisted) return false;
    if (!q) return true;
    return (
      r.process_name.toLowerCase().includes(q) ||
      r.dst.toLowerCase().includes(q) ||
      r.city.toLowerCase().includes(q) ||
      r.country.toLowerCase().includes(q) ||
      String(r.dport).includes(q)
    );
  });

  filtered.sort((a, b) => {
    const va = a[sortKey];
    const vb = b[sortKey];
    return sortAsc ? va - vb : vb - va;
  });
  return filtered;
}

function formatDrivers(drivers: TableDriver[]): string {
  if (!drivers || drivers.length === 0) return 'Nominal flow';
  return drivers
    .slice(0, 3)
    .map((d) => `${d.label} ${Math.round(d.pct)}% (${d.direction})`)
    .join(', ');
}

function protoLabel(p: number): string {
  if (p === 6) return 'TCP';
  if (p === 17) return 'UDP';
  if (p === 1) return 'ICMP';
  return String(p);
}

export function toggleConnectionsDrawer(force?: boolean): void {
  const overlay = document.getElementById('connectionsDrawer');
  if (!overlay) return;
  drawerOpen = force !== undefined ? force : !drawerOpen;
  overlay.classList.toggle('open', drawerOpen);
  if (drawerOpen) {
    renderTableView();
    renderAllowlistPanel();
  }
}

export function renderTableView(): void {
  const tbody = document.getElementById('connectionsTableBody');
  const countEl = document.getElementById('connectionsRowCount');
  if (!tbody) return;

  const list = getFilteredRows();
  if (countEl) countEl.textContent = `${list.length} / ${rows.length} rows`;

  if (list.length === 0) {
    tbody.innerHTML = `<tr><td colspan="6" class="conn-empty">No matching connections recorded yet.</td></tr>`;
    return;
  }

  tbody.innerHTML = list
    .slice(0, 200)
    .map((r) => {
      const cls = r.is_allowlisted ? 'row-allow' : r.is_anomaly ? 'row-alert' : '';
      const drivers = formatDrivers(r.top_drivers);
      const loc = r.country ? `${r.city}, ${r.country}` : r.city;
      const safeSrc = r.src.replace(/'/g, '');
      const safeDst = r.dst.replace(/'/g, '');
      const safeProc = r.process_name.replace(/'/g, '');
      return `<tr class="${cls}">
        <td><span class="proc-badge">${r.process_name}</span></td>
        <td><div class="conn-dst">${r.dst}</div><div class="conn-sub">${loc}</div></td>
        <td>${r.dport}/${protoLabel(r.proto)}</td>
        <td><div class="conn-mse">${r.mse.toFixed(4)} <span class="conn-stage">${r.stage}</span></div><div class="conn-drivers">${drivers}</div></td>
        <td style="text-align:right;">${r.hit_count}</td>
        <td class="conn-actions">
          <button class="tbl-btn ok" onclick="window.retrainNormalFlow('${safeSrc}','${safeDst}',${r.dport})">Mark Normal</button>
          <button class="tbl-btn" onclick="window.quickAllowlist('${safeProc}','${safeDst}')">Allowlist</button>
          <button class="tbl-btn danger" onclick="window.blockIp30m('${safeDst}')">Block 30m</button>
        </td>
      </tr>`;
    })
    .join('');
}

export function renderAllowlistPanel(): void {
  const container = document.getElementById('allowlistPanelItems');
  if (!container) return;
  const al = getAllowlistEntries();
  const chips: string[] = [];
  for (const p of al.processes) {
    chips.push(
      `<span class="al-chip">proc:${p} <button onclick="window.removeAllowlistItem('process','${p}')">&times;</button></span>`
    );
  }
  for (const ip of al.ip_entries) {
    chips.push(
      `<span class="al-chip">ip:${ip} <button onclick="window.removeAllowlistItem('ip','${ip}')">&times;</button></span>`
    );
  }
  container.innerHTML =
    chips.length > 0
      ? chips.join('')
      : `<span class="conn-sub">No deterministic allowlist entries yet.</span>`;
}

function downloadFile(name: string, content: string, mime: string): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function exportFilteredCsv(): void {
  const list = getFilteredRows();
  const header = 'time,process,src,dst,city,country,dport,proto,mse,stage,hits,top_drivers\n';
  const body = list
    .map((r) => {
      const drv = formatDrivers(r.top_drivers).replace(/"/g, '""');
      return `${r.timeStr},"${r.process_name}",${r.src},${r.dst},"${r.city}","${r.country}",${r.dport},${protoLabel(r.proto)},${r.mse.toFixed(6)},${r.stage},${r.hit_count},"${drv}"`;
    })
    .join('\n');
  downloadFile('oversight-connections.csv', header + body, 'text/csv;charset=utf-8');
  (window as any).__LAST_EXPORT__ = { type: 'csv', count: list.length };
}

export function exportFilteredJson(): void {
  const list = getFilteredRows();
  downloadFile(
    'oversight-connections.json',
    JSON.stringify(list, null, 2),
    'application/json;charset=utf-8'
  );
  (window as any).__LAST_EXPORT__ = { type: 'json', count: list.length };
}

export function initConnectionsDrawer(): void {
  const searchInput = document.getElementById('connSearchInput') as HTMLInputElement | null;
  if (searchInput) {
    searchInput.addEventListener('input', () => {
      searchQuery = searchInput.value;
      renderTableView();
    });
  }

  const emBtn = document.getElementById('btnEmergencyUnblock');
  if (emBtn && !isTauri) {
    emBtn.style.display = 'none';
  }

  // Expose table controls globally for inline handlers
  (window as any).toggleConnectionsDrawer = toggleConnectionsDrawer;
  (window as any).setConnFilter = (mode: 'all' | 'alerts' | 'allowlisted', btn?: HTMLElement) => {
    filterMode = mode;
    document.querySelectorAll('.conn-filter-chip').forEach((el) => el.classList.remove('active'));
    if (btn) btn.classList.add('active');
    renderTableView();
  };
  (window as any).sortConnTable = (key: 'timeMs' | 'mse' | 'hit_count') => {
    if (sortKey === key) {
      sortAsc = !sortAsc;
    } else {
      sortKey = key;
      sortAsc = false;
    }
    renderTableView();
  };
  (window as any).exportFilteredCsv = exportFilteredCsv;
  (window as any).exportFilteredJson = exportFilteredJson;
  (window as any).undoRetrainClick = () => undoLastRetrain();
  (window as any).resetModelClick = () => resetBaselineDataset();
  (window as any).emergencyUnblockClick = () => emergencyUnblockAll();
  (window as any).quickAllowlist = (proc: string, ip: string) => {
    if (proc) addAllowlistEntry('process', proc);
    else addAllowlistEntry('ip', ip);
    for (const r of rows) {
      if (r.process_name === proc || r.dst === ip) r.is_allowlisted = true;
    }
    renderTableView();
    renderAllowlistPanel();
  };
  (window as any).submitAllowlistForm = () => {
    const kindEl = document.getElementById('alKindSelect') as HTMLSelectElement | null;
    const valEl = document.getElementById('alValueInput') as HTMLInputElement | null;
    if (!kindEl || !valEl || !valEl.value.trim()) return;
    addAllowlistEntry(kindEl.value as 'process' | 'ip', valEl.value.trim());
    valEl.value = '';
    renderAllowlistPanel();
    renderTableView();
  };
  (window as any).removeAllowlistItem = (kind: 'process' | 'ip', value: string) => {
    removeAllowlistEntry(kind, value);
    renderAllowlistPanel();
    renderTableView();
  };

  // Expose live state getter for automated QA
  (window as any).__OVERSIGHT_TABLE_STATS__ = () => ({
    total: rows.length,
    filtered: getFilteredRows().length,
    maxRows: MAX_TABLE_ROWS,
    filterMode,
    allowlist: getAllowlistEntries(),
    hasDrivers: rows.some((r) => r.top_drivers && r.top_drivers.length > 0),
    drawerOpen,
    stateRef: Boolean(state),
  });
}
