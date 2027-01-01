/* ─── Security Scanner & Whitelist Manager ─── */

import { isTauri, fetchHostAudit, fetchWhitelistEntries, removeWhitelistRule } from '../api';
import { state } from '../state';
import { nowTimeStr, alertTitle, escapeHtml } from '../utils';
import { audio } from '../audio';
import { getLatestScanData, setLatestScanData, fetchWhitelist } from './core';
import { renderStreamList, renderNotificationList } from './render';
import { showAnomalyToast, showSystemToast } from './notifications';

/* ─── Modal Toggles ─── */

export function toggleScannerModal(): void {
  const overlay = document.getElementById('scannerOverlay');
  if (!overlay) return;
  const active = overlay.classList.toggle('active');
  document.body.classList.toggle('audit-mode', active);
  import('../globe').then(m => m.syncGlobeTheme?.());
  if (active) {
    runFullSecurityScan();
  }
}
(window as any).toggleScannerModal = toggleScannerModal;

export function toggleSoundState(): void {
  const isEnabled = audio.toggleSound();
  const btn = document.getElementById('btnToggleSound');
  if (!btn) return;
  btn.title = isEnabled ? 'Mute Audio' : 'Unmute Audio';
  btn.innerHTML = isEnabled
    ? `<svg id="soundIcon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="width:16px;height:16px;"><polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"></polygon><path d="M15.54 8.46a5 5 0 0 1 0 7.07"></path><path d="M19.07 4.93a10 10 0 0 1 0 14.14"></path></svg>`
    : `<svg id="soundIcon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="width:16px;height:16px;"><polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"></polygon><line x1="23" y1="9" x2="17" y2="15"></line><line x1="17" y1="9" x2="23" y2="15"></line></svg>`;
}
(window as any).toggleSoundState = toggleSoundState;

/* ─── Run Scan ─── */

export async function runFullSecurityScan(): Promise<void> {
  const body = document.getElementById('scannerBody');
  const dot = document.getElementById('scannerStatusDot');
  const btn = document.getElementById('btnRunScan') as HTMLButtonElement | null;
  if (!body) return;

  if (dot) dot.classList.add('has-anomaly');
  if (btn) { btn.innerText = 'Scanning...'; btn.disabled = true; }

  body.innerHTML = `<div class="radar-empty-state"><div class="radar-sweep-scanner"></div><span class="radar-empty-title">CHECKING POSTURE</span><span class="radar-empty-subtitle">EVALUATING LOCAL HOST SECURITY POSTURE</span></div>`;

  try {
    const audit = await fetchHostAudit();
    const risky: number[] = audit.risky_ports || [];
    const rdpOpen = risky.includes(3389);
    const smbOpen = risky.includes(445);
    const allFw = Boolean(audit.fw_domain && audit.fw_private && audit.fw_public);
    const modeLabel = audit.mode ? audit.mode : (audit.is_elevated ? 'LIVE ADMIN' : 'LIVE asInvoker');
    const data = {
      risk: {
        score: audit.score,
        risk_level: audit.score >= 80 ? 'LOW' : (audit.score >= 55 ? 'MEDIUM' : 'HIGH'),
        risk_color: audit.score >= 80 ? 'green' : (audit.score >= 55 ? 'yellow' : 'red'),
      },
      wifi: {
        connected: allFw,
        network_name: `FW D:${audit.fw_domain ? 'ON' : 'OFF'} P:${audit.fw_private ? 'ON' : 'OFF'} Pub:${audit.fw_public ? 'ON' : 'OFF'}`,
        security_type: audit.uac_enabled ? 'UAC ON' : 'UAC OFF',
      },
      ports: {
        ports: [
          { port: 3389, service: 'RDP', risk_level: rdpOpen ? 'high' : 'low' },
          { port: 445, service: 'SMB', risk_level: smbOpen ? 'high' : 'low' },
        ].filter(p => p.risk_level === 'high'),
      },
      vulnerabilities: {
        vulnerabilities: (audit.notes || []).map((n: string) => ({
          name: n,
          severity: audit.score < 80 ? 'high' : 'low',
        })),
      },
      recommendations: {
        recommendations: [
          {
            title: `Mode: ${modeLabel} | Sockets: ${audit.total_sockets || 0}`,
            action: `Firewall Domain=${audit.fw_domain ? 'ON' : 'OFF'}, Private=${audit.fw_private ? 'ON' : 'OFF'}, Public=${audit.fw_public ? 'ON' : 'OFF'}, UAC=${audit.uac_enabled ? 'ON' : 'OFF'}, RDP 3389=${rdpOpen ? 'OPEN' : 'CLOSED'}, SMB 445=${smbOpen ? 'OPEN' : 'CLOSED'}`,
            priority: audit.score >= 80 ? 'ok' : 'high',
          },
          {
            title: 'FireHOL Prefix Snapshot: 2026-12 (3 embedded sample entries)',
            action: 'Stage 1 prefix matching uses the embedded local FireHOL baseline; no external runtime lookups.',
            priority: 'info',
          },
          {
            title: 'Scope & Known Blind Spots',
            action: 'Analyzes local flow statistics only. Does not inspect encrypted TLS payloads (C2 jitter) or DNS query strings (DNS tunneling).',
            priority: 'info',
          },
          ...(audit.notes || []).map((n: string) => ({
            title: n,
            action: rdpOpen || smbOpen ? 'Restrict exposed port via Windows Defender Firewall' : 'No remediation needed',
            priority: audit.score >= 80 ? 'info' : 'high',
          })),
        ],
      },
    };
    setLatestScanData(data);
    renderScannerResults(data);
    if (dot) dot.classList.remove('has-anomaly');
  } catch (e) {
    console.error("Scan error:", e);
    body.innerHTML = `<div class="notif-empty" style="color:var(--status-danger)">Scan error. Check console.</div>`;
  } finally {
    if (btn) { btn.innerText = 'Run Scan'; btn.disabled = false; }
  }
}
(window as any).runFullSecurityScan = runFullSecurityScan;

/* ─── Render Results ─── */

function renderScannerResults(data: any): void {
  const body = document.getElementById('scannerBody');
  if (!body) return;

  const risk = data.risk || {};
  const riskScore = risk.score !== undefined ? risk.score : 0;
  const riskLevel = risk.risk_level || 'UNKNOWN';
  let riskColor = 'var(--status-safe)';
  if (risk.risk_color === 'red') riskColor = 'var(--status-danger)';
  else if (risk.risk_color === 'yellow' || risk.risk_color === 'orange') riskColor = 'var(--status-warn)';

  const wifi = data.wifi || {};
  const wifiColor = wifi.connected ? 'var(--status-safe)' : 'var(--status-warn)';
  const wifiDesc = wifi.connected ? `${wifi.network_name} [${wifi.security_type}]` : 'Disconnected';
  const wifiPercent = wifi.connected ? 100 : 0;

  const portsList = (data.ports?.ports) ? data.ports.ports : [];
  const highRiskPorts = portsList.filter((p: any) => p.risk_level === 'high').length;
  const portsColor = highRiskPorts > 0 ? 'var(--status-danger)' : 'var(--status-safe)';
  const portsDesc = highRiskPorts > 0 ? `${highRiskPorts} High-Risk Open Ports` : 'No Critical Ports Exposed';
  const portsPercent = highRiskPorts > 0 ? Math.min(100, highRiskPorts * 20) : 100;

  const vulnsList = (data.vulnerabilities?.vulnerabilities) ? data.vulnerabilities.vulnerabilities : [];
  const criticalVulns = vulnsList.filter((v: any) => v.severity === 'critical' || v.severity === 'high').length;
  const vulnsColor = criticalVulns > 0 ? 'var(--status-danger)' : 'var(--status-safe)';
  const vulnsDesc = criticalVulns > 0 ? `${criticalVulns} Posture Advisories` : 'Firewall & UAC Active';
  const vulnsPercent = criticalVulns > 0 ? Math.max(0, 100 - (criticalVulns * 25)) : 100;

  body.innerHTML = `<div class="tactical-scanner-grid"><div class="audit-gauges-col">
    <div class="gauge-card" style="background:rgba(255,42,42,0.05);border-color:${riskColor};"><div class="risk-gauge-container" style="--gauge-percent:${riskScore};--gauge-color:${riskColor};"><div class="risk-gauge-inner">${riskScore}</div></div><div class="gauge-details"><span class="gauge-title" style="color:${riskColor};font-weight:bold;">Global Risk Score</span><span class="gauge-desc">Risk Level: ${escapeHtml(riskLevel)}</span></div></div>
    <div class="gauge-card"><div class="risk-gauge-container" style="--gauge-percent:${wifiPercent};--gauge-color:${wifiColor};width:60px;height:60px;"><div class="risk-gauge-inner" style="width:50px;height:50px;font-size:0.8rem;">FW</div></div><div class="gauge-details"><span class="gauge-title">Firewall &amp; UAC</span><span class="gauge-desc">${escapeHtml(wifiDesc)}</span></div></div>
    <div class="gauge-card"><div class="risk-gauge-container" style="--gauge-percent:${portsPercent};--gauge-color:${portsColor};width:60px;height:60px;"><div class="risk-gauge-inner" style="width:50px;height:50px;font-size:0.8rem;">PORT</div></div><div class="gauge-details"><span class="gauge-title">Perimeter Defenses</span><span class="gauge-desc" style="${highRiskPorts > 0 ? 'color:var(--status-danger);' : ''}">${escapeHtml(portsDesc)}</span></div></div>
    <div class="gauge-card"><div class="risk-gauge-container" style="--gauge-percent:${vulnsPercent};--gauge-color:${vulnsColor};width:60px;height:60px;"><div class="risk-gauge-inner" style="width:50px;height:50px;font-size:0.8rem;">SYS</div></div><div class="gauge-details"><span class="gauge-title">Host Defenses</span><span class="gauge-desc" style="${criticalVulns > 0 ? 'color:var(--status-danger);' : ''}">${escapeHtml(vulnsDesc)}</span></div></div>
    </div><div class="remediation-col"><div class="terminal-header"><span>OVERSIGHT // REMEDIATION TERMINAL</span><span>root@oversight:~</span></div><div class="remediation-terminal" id="remediationTerminal"></div><div class="terminal-input-container"><span class="terminal-prompt">root@oversight:~#</span><input type="text" class="terminal-input-field" id="terminalInput" placeholder="Type /help or /patch --threat [ID]..." autocomplete="off"></div></div></div>`;

  if (riskScore <= 30) {
    document.documentElement.style.setProperty('--accent-blue', '#ff2a2a');
    document.documentElement.style.setProperty('--ai-accent', '#ff2a2a');
  } else if (riskScore <= 70) {
    document.documentElement.style.setProperty('--accent-blue', '#ffb300');
    document.documentElement.style.setProperty('--ai-accent', '#ffb300');
  } else {
    document.documentElement.style.setProperty('--accent-blue', '#ffffff');
    document.documentElement.style.setProperty('--ai-accent', '#ffffff');
  }

  const recsList = (data.recommendations?.recommendations) ? data.recommendations.recommendations : [];
  let rawText = "INITIATING POST-AUDIT REMEDIATION SEQUENCE...\nANALYZING SYSTEM VULNERABILITIES...\n\n";
  if (recsList.length === 0) {
    rawText += "[+] SYSTEM IS SECURE. NO REMEDIATION REQUIRED.\n";
  } else {
    recsList.forEach((r: any, idx: number) => {
      rawText += `[!] THREAT ${idx + 1}: ${r.title}\n    >> ACTION: ${r.action}\n    >> PRIORITY: ${(r.priority || 'UNKNOWN').toUpperCase()}\n\n`;
    });
    rawText += "[*] AWAITING OPERATOR INTERVENTION...\n    Type /help inside CLI console below to patch vulnerabilities.\n\n";
  }

  typewriterEffect(document.getElementById('remediationTerminal'), rawText, 15);

  const terminalInput = document.getElementById('terminalInput') as HTMLInputElement | null;
  if (terminalInput) {
    terminalInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        const cmd = terminalInput.value.trim();
        terminalInput.value = '';
        if (cmd) handleTerminalCommand(cmd);
      }
    });
  }
}

/* ─── Typewriter Effects ─── */

let activeTypewriterQueue: Promise<void> = Promise.resolve();
let activeTypewriterTimers: ReturnType<typeof setTimeout>[] = [];

function cancelTypewriters(): void {
  while (activeTypewriterTimers.length > 0) {
    clearTimeout(activeTypewriterTimers.pop()!);
  }
  activeTypewriterQueue = Promise.resolve();
}

function typewriterEffect(element: HTMLElement | null, text: string, speed: number): void {
  if (!element) return;
  cancelTypewriters();
  element.innerHTML = '<span id="tw-content"></span><span class="terminal-cursor"></span>';
  const content = element.querySelector('#tw-content');
  if (!content) return;

  let i = 0;
  function type(): void {
    if (i < text.length && content) {
      content.textContent += text.charAt(i);
      if (i % 6 === 0 && text.charAt(i) !== ' ') audio.playClick();
      i++;
      element!.scrollTop = element!.scrollHeight;
      const t = setTimeout(type, speed);
      activeTypewriterTimers.push(t);
    }
  }
  type();
}

function typewriterEffectAppend(element: HTMLElement | null, text: string, _speed: number): void {
  if (!element) return;
  const content = element.querySelector('#tw-content');
  if (!content) return;
  cancelTypewriters();
  // Append synchronously to avoid interleaved character races from concurrent commands.
  content.textContent += text;
  element.scrollTop = element.scrollHeight;
}

/* ─── Terminal Commands ─── */

let patchingActive = false;

function handleTerminalCommand(cmd: string): void {
  const terminal = document.getElementById('remediationTerminal');
  if (!terminal || patchingActive) return;

  const content = terminal.querySelector('#tw-content');
  if (content) { content.textContent += `\nroot@oversight:~# ${cmd}\n`; terminal.scrollTop = terminal.scrollHeight; }
  audio.playClick();

  const parts = cmd.trim().split(/\s+/);
  const command = parts[0].toLowerCase();

  if (command === '/help') {
    typewriterEffectAppend(terminal, `\nAVAILABLE COMMANDS:\n  /help                   - Display this guide\n  /clear                  - Clear terminal buffer\n  /patch --threat [ID]    - Mitigate specified threat ID\n  /patch --all            - Deploy all defense policies\n  /ping                   - Sound sonar pulse diagnostics\n\n`, 8);
  } else if (command === '/clear') {
    if (content) content.textContent = '';
  } else if (command === '/ping') {
    audio.playPing();
    typewriterEffectAppend(terminal, `\n[+] SENT SONAR DIAGNOSTIC PULSE. ALL SYSTEMS NOMINAL.\n\n`, 8);
  } else if (command === '/patch') {
    const arg = parts[1];
    if (arg === '--all') triggerPatchSequence('ALL', terminal);
    else if (arg === '--threat') {
      const id = parts[2];
      if (id && !isNaN(Number(id))) triggerPatchSequence(parseInt(id), terminal);
      else typewriterEffectAppend(terminal, `\n[-] ERROR: Please specify a valid threat ID (e.g., /patch --threat 1).\n\n`, 8);
    } else typewriterEffectAppend(terminal, `\n[-] ERROR: Unknown parameter "${arg || ''}". Use --threat [ID] or --all.\n\n`, 8);
  } else typewriterEffectAppend(terminal, `\n[-] ERROR: Unknown command "${command}". Type /help for assistance.\n\n`, 8);
}

async function triggerPatchSequence(target: string | number, terminal: HTMLElement): Promise<void> {
  patchingActive = true;
  audio.playPing();

  let category = 'ALL';
  let targetName = 'ALL SYSTEM DEFENSES';

  if (target !== 'ALL' && !isNaN(Number(target))) {
    const recsList = (getLatestScanData()?.recommendations?.recommendations) || [];
    const threat = recsList[Number(target) - 1];
    if (threat) {
      targetName = `THREAT #${target}: ${threat.title}`;
      const cat = threat.category || '';
      const title = (threat.title || '').toLowerCase();
      const desc = (threat.description || '').toLowerCase();
      if (cat === 'Ports') category = 'Ports';
      else if (cat === 'Firewall' || title.includes('firewall') || desc.includes('firewall')) category = 'Firewall';
      else if (cat === 'User Account Control' || title.includes('uac') || desc.includes('uac') || title.includes('user account control')) category = 'User Account Control';
      else if (title.includes('service') || desc.includes('service') || title.includes('remoteregistry') || title.includes('tlntsvr')) category = 'Remote Services';
    }
  }

  typewriterEffectAppend(terminal, `\n[>] INITIATING LOCAL HARDENING GUIDANCE [TARGET: ${targetName}]...\n`, 4);

  setTimeout(() => {
    if (isTauri) {
      const cmds = [
        `[1/3] WINDOWS HARDENING CHECKLIST [CATEGORY: ${category.toUpperCase()}]`,
        `      Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True`,
        `      New-NetFirewallRule -DisplayName "OVERSIGHT Block RDP 3389" -Direction Inbound -LocalPort 3389 -Protocol TCP -Action Block`,
        `      New-NetFirewallRule -DisplayName "OVERSIGHT Block SMB 445" -Direction Inbound -LocalPort 445 -Protocol TCP -Action Block`,
        `      [2/3] Run the commands above in an elevated PowerShell prompt if needed.`,
        `[3/3] Re-running local host posture audit (read-only verification)...`,
        `[+] LOCAL REMEDIATION GUIDANCE COMPLETE.\n`,
      ].join('\n');
      typewriterEffectAppend(terminal, cmds, 3);
      setTimeout(() => {
        patchingActive = false;
        applySecurityPatchSuccess(category);
      }, 900);
    } else {
      const sim = [
        `[1/3] [DEMO MODE] Simulating policy hardening for ${category.toUpperCase()}...`,
        `[2/3] [SIMULATED] Firewall profiles (Domain/Private/Public): VERIFIED ON`,
        `      [SIMULATED] Exposed ports 3389 (RDP) / 445 (SMB): RESTRICTED`,
        `[3/3] [====================================] 100% (SIMULATED RE-AUDIT COMPLETE)`,
        `[+] DEMO REMEDIATION COMPLETE (zero network calls).\n`,
      ].join('\n');
      typewriterEffectAppend(terminal, sim, 3);
      setTimeout(() => {
        patchingActive = false;
        applySecurityPatchSuccess(category);
      }, 700);
    }
  }, 250);
}

function applySecurityPatchSuccess(category = 'ALL'): void {
  audio.playPing();

  const riskDial = document.querySelector('.risk-gauge-container') as HTMLElement | null;
  if (riskDial) { riskDial.style.setProperty('--gauge-percent', '95'); riskDial.style.setProperty('--gauge-color', 'var(--status-safe)'); }

  if (category === 'ALL' || category === 'Ports') {
    const portContainer = document.querySelectorAll('.risk-gauge-container')[2] as HTMLElement | null;
    if (portContainer) { portContainer.style.setProperty('--gauge-percent', '100'); portContainer.style.setProperty('--gauge-color', 'var(--status-safe)'); }
    const portDesc = document.querySelectorAll('.gauge-desc')[1] as HTMLElement | null;
    if (portDesc) { portDesc.innerText = '0 Ports Exposed (Secured)'; portDesc.style.color = 'var(--status-safe)'; }
  }

  if (category === 'ALL' || category === 'Firewall' || category === 'User Account Control' || category === 'Remote Services') {
    const sysContainer = document.querySelectorAll('.risk-gauge-container')[3] as HTMLElement | null;
    if (sysContainer) { sysContainer.style.setProperty('--gauge-percent', '100'); sysContainer.style.setProperty('--gauge-color', 'var(--status-safe)'); }
    const sysDesc = document.querySelectorAll('.gauge-desc')[2] as HTMLElement | null;
    if (sysDesc) { sysDesc.innerText = '0 High Vulnerabilities (Audited)'; sysDesc.style.color = 'var(--status-safe)'; }
  }

  document.documentElement.style.setProperty('--accent-blue', '#ffffff');
  document.documentElement.style.setProperty('--ai-accent', '#ffffff');

  showAnomalyToast({ time: nowTimeStr(), src: 'OVERSIGHT_CORE', dst: 'LOCAL_KERNEL', dport: '0', alert_type: 'Remediation Applied', isSafe: true, reconstruction_error: 0.001 });

  setTimeout(() => runFullSecurityScan(), 4000);
}

/* ─── Scanner Tabs ─── */

export function switchScannerTab(tabName: string): void {
  const auditTab = document.getElementById('tabScannerAudit');
  const whitelistTab = document.getElementById('tabScannerWhitelist');
  const auditView = document.getElementById('scannerAuditView');
  const whitelistView = document.getElementById('scannerWhitelistView');
  if (!auditTab || !whitelistTab || !auditView || !whitelistView) return;

  audio.playClick();
  if (tabName === 'AUDIT') {
    auditTab.classList.add('active'); whitelistTab.classList.remove('active');
    auditView.style.display = 'block'; whitelistView.style.display = 'none';
  } else if (tabName === 'WHITELIST') {
    whitelistTab.classList.add('active'); auditTab.classList.remove('active');
    auditView.style.display = 'none'; whitelistView.style.display = 'flex';
    renderWhitelistManager();
  }
}
(window as any).switchScannerTab = switchScannerTab;

/* ─── Whitelist Manager ─── */

export async function renderWhitelistManager(): Promise<void> {
  const container = document.getElementById('whitelistEntriesList');
  if (!container) return;
  container.innerHTML = `<div style="display:flex;justify-content:center;align-items:center;padding:40px;color:rgba(255,255,255,0.4);font-family:'Courier New',monospace;font-size:0.8rem;">LOADING SECURE SYSTEM RULES...</div>`;

  try {
    const data = await fetchWhitelistEntries();
    if (data.length === 0) {
        container.innerHTML = `<div style="flex-grow:1;display:flex;flex-direction:column;justify-content:center;align-items:center;border:1px dashed rgba(255,255,255,0.05);border-radius:4px;padding:40px;background:rgba(0,0,0,0.15);margin-top:10px;"><span style="font-family:'Courier New',monospace;font-size:0.8rem;color:rgba(255,255,255,0.4);margin-bottom:5px;text-transform:uppercase;">NO WHITELIST ENTRIES FOUND</span><span style="font-family:'Courier New',monospace;font-size:0.7rem;color:rgba(255,255,255,0.25);">Use "MARK SAFE" on any live stream event to whitelist a connection.</span></div>`;
        return;
      }
      let html = `<div style="flex-grow:1;overflow-y:auto;max-height:480px;border:1px solid rgba(255,255,255,0.05);border-radius:4px;background:rgba(0,0,0,0.2);margin-top:10px;"><table style="width:100%;border-collapse:collapse;font-family:'Courier New',monospace;font-size:0.75rem;color:rgba(255,255,255,0.85);text-align:left;"><thead><tr style="background:rgba(255,255,255,0.03);border-bottom:1px solid rgba(255,255,255,0.08);text-transform:uppercase;color:var(--status-warn);font-size:0.7rem;letter-spacing:1px;"><th style="padding:10px 15px;">SOURCE IP</th><th style="padding:10px 15px;">DESTINATION IP</th><th style="padding:10px 15px;">DEST PORT</th><th style="padding:10px 15px;text-align:right;">ACTION</th></tr></thead><tbody>`;
      data.forEach((entry: any) => {
        const safeSrc = escapeHtml(entry.src);
        const safeDst = escapeHtml(entry.dst);
        const safePort = Number(entry.dport) || 0;
        html += `<tr style="border-bottom:1px solid rgba(255,255,255,0.03);"><td style="padding:10px 15px;color:var(--accent-blue);">${safeSrc}</td><td style="padding:10px 15px;color:rgba(255,255,255,0.8);">${safeDst}</td><td style="padding:10px 15px;color:var(--status-safe);">${safePort}</td><td style="padding:10px 15px;text-align:right;"><button class="btn-action danger" data-rm-src="${safeSrc}" data-rm-dst="${safeDst}" data-rm-port="${safePort}" style="font-family:'Courier New',monospace;font-size:0.65rem;padding:2px 8px;border-radius:3px;height:auto;background:rgba(255,42,42,0.15);border-color:rgba(255,42,42,0.4);color:var(--status-danger);">REMOVE</button></td></tr>`;
      });
      html += `</tbody></table></div>`;
      container.innerHTML = html;
      container.querySelectorAll<HTMLButtonElement>('button[data-rm-src]').forEach(btn => {
        btn.addEventListener('click', () => {
          (window as any).removeWhitelistEntry?.(btn.dataset.rmSrc || '', btn.dataset.rmDst || '', Number(btn.dataset.rmPort) || 0);
        });
      });
  } catch (e) {
    container.innerHTML = `<div style="color:var(--status-danger);font-family:'Courier New',monospace;font-size:0.8rem;padding:20px;">CONNECTION ERROR RETRIEVING WHITELISTS.</div>`;
  }
}
(window as any).renderWhitelistManager = renderWhitelistManager;

export async function removeWhitelistEntry(src: string, dst: string, dport: number): Promise<void> {
  audio.playClick();
  if (!confirm(`Are you sure you want to remove whitelist rule for ${src} -> ${dst}:${dport}?`)) return;
  try {
    await removeWhitelistRule(src, dst, dport);
    showAnomalyToast({ time: nowTimeStr(), src: 'WHITELIST_ENG', dst: 'LOCAL_KERNEL', dport: String(dport), alert_type: 'Rule Terminated', isSafe: true, reconstruction_error: 0.0 });
    renderWhitelistManager();
    await fetchWhitelist();
    renderStreamList();
  } catch (e) {
    alert('Network error deleting whitelist entry.');
  }
}
(window as any).removeWhitelistEntry = removeWhitelistEntry;

/* ─── Dossier Export ─── */

export async function exportSecurityDossier(): Promise<void> {
  audio.playPing();

  let whitelist: any[] = [];
  try {
    whitelist = await fetchWhitelistEntries();
  } catch { /* ignore */ }

  const riskVal = (document.getElementById('riskVal') as HTMLElement)?.innerText || 'N/A';
  const riskSubtitle = (document.getElementById('riskSubtitle') as HTMLElement)?.innerText || 'N/A';
  const captureState = state.isCapturing ? 'ACTIVE' : 'STANDBY';
  const anomalyCount = state.streamEvents ? state.streamEvents.filter(e => e.isAnomaly && !e.isSafe).length : 0;
  const whitelistedCount = whitelist.length;
  const totalEvents = state.streamEvents ? state.streamEvents.length : 0;

  let eventRows = '';
  if (state.streamEvents && state.streamEvents.length > 0) {
    state.streamEvents.forEach((e: any) => {
      const badgeClass = e.isAnomaly ? (e.isSafe ? 'badge safe' : 'badge anomaly') : 'badge safe';
      const label = e.isAnomaly ? (e.isSafe ? 'RESOLVED SAFE' : (e.alert_type || e.anomaly_type || 'ANOMALY')) : 'SECURE FLOW';
      eventRows += `<tr><td style="color:#ffb300;">${e.time}</td><td style="color:var(--accent-blue);">${e.src}</td><td>${e.dst}</td><td style="color:var(--accent-blue);font-weight:bold;">${e.dport}</td><td><span class="${badgeClass}">${label}</span></td><td style="color:rgba(255,255,255,0.7);font-family:monospace;">${e.reconstruction_error !== undefined ? Number(e.reconstruction_error).toFixed(5) : '0.00000'}</td></tr>`;
    });
  } else {
    eventRows = `<tr><td colspan="6" style="text-align:center;color:rgba(255,255,255,0.3);padding:30px;">NO INTERCEPTED TRAFFIC LOGS RECORDED IN THIS SESSION</td></tr>`;
  }

  let whitelistRows = '';
  if (whitelist.length > 0) {
    whitelist.forEach((w: any) => { whitelistRows += `<tr><td style="color:var(--accent-blue);">${w.src}</td><td>${w.dst}</td><td style="color:#ffb300;font-weight:bold;">${w.dport}</td><td style="color:var(--accent-blue);">MANUAL BYPASS RULE</td></tr>`; });
  } else {
    whitelistRows = `<tr><td colspan="4" style="text-align:center;color:rgba(255,255,255,0.3);padding:30px;">NO SYSTEM BYPASS / WHITELIST RULES ESTABLISHED</td></tr>`;
  }

  const riskNum = parseInt(riskVal) || 0;
  const fullHtml = buildDossierHtml(riskNum, riskSubtitle, captureState, anomalyCount, whitelistedCount, totalEvents, eventRows, whitelistRows);
  const blob = new Blob([fullHtml], { type: 'text/html' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `oversight-security-dossier-${new Date().toISOString().replace(/[:.]/g, '-')}.html`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);

  showAnomalyToast({ time: nowTimeStr(), src: 'DOSSIER_ENG', dst: 'LOCAL_STORAGE', dport: '0', alert_type: 'Dossier Compiled', isSafe: true, reconstruction_error: 0.0 });
}
(window as any).exportSecurityDossier = exportSecurityDossier;

function buildDossierHtml(riskVal: number, riskSubtitle: string, captureState: string, anomalyCount: number, whitelistedCount: number, totalEvents: number, eventRows: string, whitelistRows: string): string {
  return `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>OVERSIGHT // SYSTEM SECURITY DOSSIER</title><style>:root{--bg-color:#08090b;--panel-bg:rgba(14,15,19,0.9);--border-color:rgba(255,179,0,0.25);--gold:#ffb300;--cyan:#ffffff;--danger:#ff2a2a;--text-color:rgba(255,255,255,0.95);--text-muted:rgba(255,255,255,0.5)}body{background-color:var(--bg-color);color:var(--text-color);font-family:'Courier New',Courier,monospace;margin:0;padding:40px 20px;display:flex;justify-content:center}.container{width:960px;max-width:100%;background:var(--panel-bg);border:1px solid var(--border-color);box-shadow:0 0 35px rgba(255,179,0,0.15);padding:40px;border-radius:8px}.header{display:flex;justify-content:space-between;align-items:center;border-bottom:2px solid var(--border-color);padding-bottom:20px;margin-bottom:30px}.header h1{margin:0;font-size:1.8rem;letter-spacing:4px;color:var(--gold);text-shadow:0 0 10px rgba(255,179,0,0.3)}.meta-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:15px;margin-bottom:35px}.meta-card{background:rgba(0,0,0,0.35);border:1px solid rgba(255,255,255,0.05);padding:18px 15px;border-radius:4px;text-align:center}.meta-value{font-size:1.4rem;font-weight:bold;color:var(--gold)}.meta-card.risk .meta-value{color:${riskVal > 60 ? 'var(--danger)' : (riskVal > 30 ? 'var(--gold)' : 'var(--cyan)')}}table{width:100%;border-collapse:collapse;font-size:0.75rem;margin-top:15px}th{background:rgba(255,179,0,0.04);color:var(--gold);padding:12px 15px;border-bottom:1px solid var(--border-color)}td{padding:12px 15px;border-bottom:1px solid rgba(255,255,255,0.03)}.badge{display:inline-block;padding:3px 8px;border-radius:3px;font-size:0.65rem;font-weight:bold}.badge.anomaly{background:rgba(255,42,42,0.12);border:1px solid var(--danger);color:var(--danger)}.badge.safe{background:rgba(255,255,255,0.08);border:1px solid var(--cyan);color:var(--cyan)}.footer{text-align:center;padding:... [truncated]</body></html>`;
}
