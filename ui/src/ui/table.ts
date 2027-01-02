/* Searchable Connections & Alerts Table + Model/Firewall Safety Drawer */

import { state } from '../state';
import { setHomeCoords } from '../globe';
import { isValidIpOrCidr, isProtectedLocalIp } from '../utils';
import { showSystemToast } from './notifications';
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
  const countEl = document.getElementById('connectionsRowCount');
  if (countEl && !drawerOpen) {
    countEl.textContent = `${rows.length} / ${rows.length} rows`;
  }
  if (drawerOpen) {
    const tbody = document.getElementById('connectionsTableBody');
    const interacting = tbody ? tbody.matches(':hover') || tbody.contains(document.activeElement) : false;
    if (!interacting) renderTableView();
    else if (countEl) countEl.textContent = `${getFilteredRows().length} / ${rows.length} rows`;
  }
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
    tbody.innerHTML = '';
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 6;
    td.className = 'conn-empty';
    td.textContent = 'No matching connections recorded yet.';
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  const frag = document.createDocumentFragment();
  for (const r of list.slice(0, 200)) {
    const tr = document.createElement('tr');
    const cls = r.is_allowlisted ? 'row-allow' : r.is_anomaly ? 'row-alert' : '';
    if (cls) tr.className = cls;

    const drivers = formatDrivers(r.top_drivers);
    const loc = r.country ? `${r.city}, ${r.country}` : r.city;

    const tdProc = document.createElement('td');
    const procBadge = document.createElement('span');
    procBadge.className = 'proc-badge';
    procBadge.textContent = r.process_name;
    tdProc.appendChild(procBadge);

    const tdDst = document.createElement('td');
    const dstDiv = document.createElement('div');
    dstDiv.className = 'conn-dst';
    dstDiv.textContent = r.dst;
    const subDiv = document.createElement('div');
    subDiv.className = 'conn-sub';
    subDiv.textContent = loc;
    tdDst.appendChild(dstDiv);
    tdDst.appendChild(subDiv);

    const tdPort = document.createElement('td');
    tdPort.textContent = `${r.dport}/${protoLabel(r.proto)}`;

    const tdMse = document.createElement('td');
    const mseDiv = document.createElement('div');
    mseDiv.className = 'conn-mse';
    mseDiv.textContent = `${r.mse.toFixed(4)} `;
    const stageSpan = document.createElement('span');
    stageSpan.className = 'conn-stage';
    stageSpan.textContent = r.stage;
    mseDiv.appendChild(stageSpan);
    const drvDiv = document.createElement('div');
    drvDiv.className = 'conn-drivers';
    drvDiv.textContent = drivers;
    tdMse.appendChild(mseDiv);
    tdMse.appendChild(drvDiv);

    const tdHits = document.createElement('td');
    tdHits.style.textAlign = 'right';
    tdHits.textContent = String(r.hit_count);

    const tdAct = document.createElement('td');
    tdAct.className = 'conn-actions';

    const btnNormal = document.createElement('button');
    btnNormal.className = 'tbl-btn ok';
    btnNormal.textContent = 'Mark Normal';
    const canMarkNormal = r.is_anomaly && !r.is_allowlisted;
    btnNormal.disabled = !canMarkNormal;
    btnNormal.title = canMarkNormal
      ? 'Retrain model on this flow as benign'
      : (r.is_allowlisted ? 'Already allowlisted' : 'Already normal');
    if (canMarkNormal) {
      btnNormal.addEventListener('click', () => {
        void retrainNormalFlow(r.src, r.dst, r.dport, r.raw_features, r.process_name);
        for (const row of rows) {
          const sameProc = Boolean(r.process_name) && row.process_name === r.process_name;
          const sameEndpoint = row.dst === r.dst && row.dport === r.dport;
          if (sameProc || sameEndpoint) {
            row.is_allowlisted = true;
            row.is_anomaly = false;
          }
        }
        renderAllowlistPanel();
        renderTableView();
      });
    }

    const btnAllow = document.createElement('button');
    btnAllow.className = 'tbl-btn';
    btnAllow.textContent = 'Allowlist';
    btnAllow.addEventListener('click', () => (window as any).quickAllowlist(r.process_name, r.dst));

    const btnBlock = document.createElement('button');
    btnBlock.className = 'tbl-btn danger';
    btnBlock.textContent = 'Block 30m';
    const isProtected = isProtectedLocalIp(r.dst);
    btnBlock.disabled = isProtected;
    btnBlock.title = isProtected
      ? 'Protected loopback/LAN/private address'
      : `Temporarily block ${r.dst} for 30 minutes`;
    if (!isProtected) {
      btnBlock.addEventListener('click', () => blockIp30m(r.dst));
    }

    tdAct.appendChild(btnNormal);
    tdAct.appendChild(btnAllow);
    tdAct.appendChild(btnBlock);

    tr.appendChild(tdProc);
    tr.appendChild(tdDst);
    tr.appendChild(tdPort);
    tr.appendChild(tdMse);
    tr.appendChild(tdHits);
    tr.appendChild(tdAct);
    frag.appendChild(tr);
  }
  tbody.innerHTML = '';
  tbody.appendChild(frag);
}

export function renderAllowlistPanel(): void {
  const container = document.getElementById('allowlistPanelItems');
  if (!container) return;
  const al = getAllowlistEntries();
  container.innerHTML = '';

  const appendChip = (kind: 'process' | 'ip', label: string) => {
    const chip = document.createElement('span');
    chip.className = 'al-chip';
    chip.title = `${kind === 'process' ? 'proc' : 'ip'}:${label}`;
    const txt = document.createElement('span');
    txt.className = 'al-chip-text';
    txt.textContent = `${kind === 'process' ? 'proc' : 'ip'}:${label}`;
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.textContent = '\u00d7';
    btn.setAttribute('aria-label', `Remove ${label}`);
    btn.addEventListener('click', () => {
      removeAllowlistEntry(kind, label);
      renderAllowlistPanel();
      renderTableView();
    });
    chip.appendChild(txt);
    chip.appendChild(btn);
    container.appendChild(chip);
  };

  for (const p of al.processes) appendChip('process', p);
  for (const ip of al.ip_entries) appendChip('ip', ip);

  if (al.processes.length === 0 && al.ip_entries.length === 0) {
    const empty = document.createElement('span');
    empty.className = 'conn-sub';
    empty.textContent = 'No deterministic allowlist entries yet.';
    container.appendChild(empty);
  }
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
  if (list.length === 0) {
    showSystemToast('EXPORT SKIPPED', 'No matching rows to export.', true);
    return;
  }
  const header = 'time,process,src,dst,city,country,dport,proto,mse,stage,hits,top_drivers\n';
  const body = list
    .map((r) => {
      const drv = formatDrivers(r.top_drivers).replace(/"/g, '""');
      return `${r.timeStr},"${r.process_name}",${r.src},${r.dst},"${r.city}","${r.country}",${r.dport},${protoLabel(r.proto)},${r.mse.toFixed(6)},${r.stage},${r.hit_count},"${drv}"`;
    })
    .join('\n');
  downloadFile('oversight-connections.csv', header + body, 'text/csv;charset=utf-8');
  (window as any).__LAST_EXPORT__ = { type: 'csv', count: list.length };
  showSystemToast('CSV EXPORTED', `Downloaded oversight-connections.csv (${list.length} rows).`, false);
}

export function exportFilteredJson(): void {
  const list = getFilteredRows();
  if (list.length === 0) {
    showSystemToast('EXPORT SKIPPED', 'No matching rows to export.', true);
    return;
  }
  downloadFile(
    'oversight-connections.json',
    JSON.stringify(list, null, 2),
    'application/json;charset=utf-8'
  );
  (window as any).__LAST_EXPORT__ = { type: 'json', count: list.length };
  showSystemToast('JSON EXPORTED', `Downloaded oversight-connections.json (${list.length} rows).`, false);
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

  const homeInput = document.getElementById('homeCoordsInput') as HTMLInputElement | null;
  const homeSaveBtn = document.getElementById('btnSaveHomeCoords') as HTMLButtonElement | null;
  if (homeInput) {
    try {
      const saved = localStorage.getItem('oversight_home_coords');
      if (saved) {
        const parsed = JSON.parse(saved);
        if (Number.isFinite(parsed?.lat) && Number.isFinite(parsed?.lng)) {
          homeInput.value = `${Number(parsed.lat).toFixed(2)}, ${Number(parsed.lng).toFixed(2)}`;
        }
      } else {
        homeInput.value = `${state.userLat.toFixed(2)}, ${state.userLng.toFixed(2)}`;
      }
    } catch {
      homeInput.value = `${state.userLat.toFixed(2)}, ${state.userLng.toFixed(2)}`;
    }
  }
  if (homeSaveBtn && homeInput) {
    homeSaveBtn.addEventListener('click', () => {
      const parts = homeInput.value.split(',').map((s) => parseFloat(s.trim()));
      if (
        parts.length === 2 &&
        Number.isFinite(parts[0]) &&
        Number.isFinite(parts[1]) &&
        Math.abs(parts[0]) <= 90 &&
        Math.abs(parts[1]) <= 180
      ) {
        setHomeCoords(parts[0], parts[1]);
        homeInput.value = `${parts[0].toFixed(2)}, ${parts[1].toFixed(2)}`;
        showSystemToast('HOME NODE SAVED', `Pinned HOME_NODE to ${homeInput.value}.`, false);
      } else {
        showSystemToast('HOME COORDS INVALID', 'Enter valid lat, lng (e.g. 12.97, 77.59).', true);
      }
    });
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
  (window as any).resetModelClick = () => {
    if (!window.confirm('Reset autoencoder weights back to the factory model_weights.json baseline and clear session overrides?')) return;
    resetBaselineDataset();
  };
  (window as any).emergencyUnblockClick = () => emergencyUnblockAll();
  (window as any).quickAllowlist = (proc: string, ip: string) => {
    if (proc) addAllowlistEntry('process', proc);
    else addAllowlistEntry('ip', ip);
    for (const r of rows) {
      if ((proc && r.process_name === proc) || (!proc && r.dst === ip)) {
        r.is_allowlisted = true;
        r.is_anomaly = false;
      }
    }
    renderTableView();
    renderAllowlistPanel();
  };
  (window as any).submitAllowlistForm = () => {
    const kindEl = document.getElementById('alKindSelect') as HTMLSelectElement | null;
    const valEl = document.getElementById('alValueInput') as HTMLInputElement | null;
    if (!kindEl || !valEl) return;
    const kind = kindEl.value as 'process' | 'ip';
    const raw = valEl.value.trim();
    if (!raw) {
      showSystemToast('ALLOWLIST VALIDATION', 'Entry cannot be empty.', true);
      return;
    }
    if (kind === 'ip' && !isValidIpOrCidr(raw)) {
      showSystemToast('ALLOWLIST VALIDATION', `Invalid IP/CIDR entry: ${raw.slice(0, 48)}`, true);
      return;
    }
    if (kind === 'process' && raw.length > 64) {
      showSystemToast('ALLOWLIST VALIDATION', 'Process name must be 64 characters or fewer.', true);
      return;
    }
    addAllowlistEntry(kind, raw);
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
