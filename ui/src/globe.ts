import { state } from './state';
import { makeId, nowTimeStr, getGlobalArcs, getSelectedFlowEndpoints, checkIsLocalIp, checkIsLocalConnection, escapeHtml } from './utils';
import type { GlobeArc } from './types';
import Globe from 'globe.gl';
import * as THREE from 'three';
import { feature } from 'topojson-client';
import countriesAtlas from 'world-atlas/countries-110m.json';

const MAX_CONCURRENT_ARCS = 40;
const USER_DRAG_PAUSE_MS = 4000;
const WEBGL_WATCHDOG_MS = 8000;

let landFeatures: any[] = [];
try {
  const topo = countriesAtlas as any;
  const fc = feature(topo, topo.objects.countries) as any;
  landFeatures = fc?.features || [];
} catch (e) {
  console.warn('Failed to decode offline world-atlas topology:', e);
}

interface ThemePalette {
  name: string;
  coast: string;
  landCap: string;
  atmosphere: string;
  accentHex: string;
  normalArc: [string, string];
  warningArc: [string, string];
  threatArc: [string, string];
}

function getActiveTheme(): ThemePalette {
  const cls = document.body.classList;
  if (cls.contains('retraining-mode')) {
    return {
      name: 'retraining',
      coast: '#a78bfa',
      landCap: '#1a1030',
      atmosphere: '#a78bfa',
      accentHex: '#a78bfa',
      normalArc: ['#a78bfa', '#c4b5fd'],
      warningArc: ['#f59e0b', '#fbbf24'],
      threatArc: ['#ef4444', '#f87171'],
    };
  }
  if (cls.contains('audit-mode')) {
    return {
      name: 'audit',
      coast: '#38bdf8',
      landCap: '#0a1a2e',
      atmosphere: '#38bdf8',
      accentHex: '#38bdf8',
      normalArc: ['#38bdf8', '#7dd3fc'],
      warningArc: ['#f59e0b', '#fbbf24'],
      threatArc: ['#ef4444', '#f87171'],
    };
  }
  if (cls.contains('panic-mode')) {
    return {
      name: 'panic',
      coast: '#ef4444',
      landCap: '#260c12',
      atmosphere: '#ef4444',
      accentHex: '#ef4444',
      normalArc: ['#5ec7c0', '#86e3dc'],
      warningArc: ['#f59e0b', '#fbbf24'],
      threatArc: ['#ef4444', '#f87171'],
    };
  }
  if (cls.contains('warning-mode')) {
    return {
      name: 'warning',
      coast: '#f59e0b',
      landCap: '#1c180e',
      atmosphere: '#f59e0b',
      accentHex: '#f59e0b',
      normalArc: ['#5ec7c0', '#86e3dc'],
      warningArc: ['#f59e0b', '#fbbf24'],
      threatArc: ['#ef4444', '#f87171'],
    };
  }
  return {
    name: 'normal',
    coast: '#5ec7c0',
    landCap: '#0e2230',
    atmosphere: '#5ec7c0',
    accentHex: '#5ec7c0',
    normalArc: ['#5ec7c0', '#86e3dc'],
    warningArc: ['#f59e0b', '#fbbf24'],
    threatArc: ['#ef4444', '#f87171'],
  };
}

let lastGlobeUpdate = 0;
let updateTimeoutId: ReturnType<typeof setTimeout> | null = null;
let currentFocusedFlowId: string | null = null;
let userDragPausedUntil = 0;
let lastAppliedTheme = '';
let ecoMode = false;
let webglReady = false;
let svgLayer: SVGSVGElement | null = null;
let svgMarkersGroup: SVGGElement | null = null;
let webglHost: HTMLDivElement | null = null;

function projectEquirect(lng: number, lat: number, w = 960, h = 480): [number, number] {
  const x = ((lng + 180) / 360) * w;
  const y = ((90 - lat) / 180) * h;
  return [x, y];
}

function computeOrbitalAltitude(startLat: number, startLng: number, endLat: number, endLng: number): number {
  const { distance } = getMidpointAndDistance(startLat, startLng, endLat, endLng);
  const frac = Math.min(1, Math.max(0, distance / Math.PI));
  return 0.14 + Math.pow(frac, 0.85) * 0.5;
}

function buildSvgPathFromRings(rings: number[][][]): string {
  let d = '';
  for (const ring of rings) {
    let segOpen = false;
    let prevLng: number | null = null;
    let crossedSeam = false;
    for (let i = 0; i < ring.length; i++) {
      const [lng, lat] = ring[i];
      const [x, y] = projectEquirect(lng, lat);
      if (prevLng !== null && Math.abs(lng - prevLng) > 180) {
        // Split subpath across +/-180 deg antimeridian to prevent horizontal wrap streaks.
        crossedSeam = true;
        d += `M${x.toFixed(1)},${y.toFixed(1)}`;
        segOpen = true;
      } else if (i === 0 || !segOpen) {
        d += `M${x.toFixed(1)},${y.toFixed(1)}`;
        segOpen = true;
      } else {
        d += `L${x.toFixed(1)},${y.toFixed(1)}`;
      }
      prevLng = lng;
    }
    if (!crossedSeam && segOpen) {
      d += 'Z';
    }
  }
  return d;
}

function render2dFallbackSvg(container: HTMLElement): void {
  if (svgLayer) return;
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('id', 'globe2dFallback');
  svg.setAttribute('viewBox', '0 0 960 480');
  svg.setAttribute('preserveAspectRatio', 'xMidYMid meet');
  svg.style.cssText =
    'position:absolute;inset:0;width:100%;height:100%;background:#060b12;transition:opacity 0.5s ease;pointer-events:none;z-index:1;';

  // Faint graticule grid
  const grid = document.createElementNS(ns, 'g');
  grid.setAttribute('stroke', 'rgba(94,199,192,0.12)');
  grid.setAttribute('stroke-width', '0.6');
  for (let lon = -150; lon <= 150; lon += 30) {
    const [x] = projectEquirect(lon, 0);
    const l = document.createElementNS(ns, 'line');
    l.setAttribute('x1', String(x));
    l.setAttribute('y1', '0');
    l.setAttribute('x2', String(x));
    l.setAttribute('y2', '480');
    grid.appendChild(l);
  }
  for (let lat = -60; lat <= 60; lat += 30) {
    const [, y] = projectEquirect(0, lat);
    const l = document.createElementNS(ns, 'line');
    l.setAttribute('x1', '0');
    l.setAttribute('y1', String(y));
    l.setAttribute('x2', '960');
    l.setAttribute('y2', String(y));
    grid.appendChild(l);
  }
  svg.appendChild(grid);

  const landGroup = document.createElementNS(ns, 'g');
  landGroup.setAttribute('id', 'svgLandPaths');
  const theme = getActiveTheme();
  for (const feat of landFeatures) {
    const geom = feat?.geometry;
    if (!geom) continue;
    let d = '';
    if (geom.type === 'Polygon') {
      d = buildSvgPathFromRings(geom.coordinates);
    } else if (geom.type === 'MultiPolygon') {
      for (const poly of geom.coordinates) {
        d += buildSvgPathFromRings(poly);
      }
    }
    if (!d) continue;
    const p = document.createElementNS(ns, 'path');
    p.setAttribute('d', d);
    p.setAttribute('fill', '#0e2230');
    p.setAttribute('stroke', theme.accentHex);
    p.setAttribute('stroke-width', '0.7');
    p.setAttribute('stroke-opacity', '0.78');
    landGroup.appendChild(p);
  }
  svg.appendChild(landGroup);

  const markers = document.createElementNS(ns, 'g');
  markers.setAttribute('id', 'svgThreatMarkers');
  svg.appendChild(markers);

  container.style.position = 'relative';
  container.appendChild(svg);
  svgLayer = svg;
  svgMarkersGroup = markers;
}

function update2dSvgMarkers(): void {
  if (!svgLayer || !svgMarkersGroup) return;
  const theme = getActiveTheme();
  svgLayer.querySelectorAll('#svgLandPaths path').forEach((p) => {
    p.setAttribute('stroke', theme.accentHex);
  });

  const ns = 'http://www.w3.org/2000/svg';
  while (svgMarkersGroup.firstChild) svgMarkersGroup.removeChild(svgMarkersGroup.firstChild);

  const [hx, hy] = projectEquirect(state.userLng, state.userLat);
  const home = document.createElementNS(ns, 'circle');
  home.setAttribute('cx', String(hx));
  home.setAttribute('cy', String(hy));
  home.setAttribute('r', '4');
  home.setAttribute('fill', '#5ec7c0');
  svgMarkersGroup.appendChild(home);

  for (const arc of state.activeArcs.slice(0, 24) as any[]) {
    const isOut = Math.abs(arc.startLat - state.userLat) < 0.01;
    const rLat = isOut ? arc.endLat : arc.startLat;
    const rLng = isOut ? arc.endLng : arc.startLng;
    const [rx, ry] = projectEquirect(rLng, rLat);
    const col = arc.isAnomaly ? '#ef4444' : theme.accentHex;

    const line = document.createElementNS(ns, 'line');
    line.setAttribute('x1', String(hx));
    line.setAttribute('y1', String(hy));
    line.setAttribute('x2', String(rx));
    line.setAttribute('y2', String(ry));
    line.setAttribute('stroke', col);
    line.setAttribute('stroke-width', arc.isAnomaly ? '1.6' : '0.9');
    line.setAttribute('stroke-opacity', '0.75');
    svgMarkersGroup.appendChild(line);

    const dot = document.createElementNS(ns, 'circle');
    dot.setAttribute('cx', String(rx));
    dot.setAttribute('cy', String(ry));
    dot.setAttribute('r', arc.isAnomaly ? '4.5' : '2.8');
    dot.setAttribute('fill', col);
    svgMarkersGroup.appendChild(dot);
  }
}

export function isEcoMode(): boolean {
  return ecoMode;
}

export function setEcoMode(enabled: boolean): void {
  ecoMode = enabled;
  if (svgLayer) {
    svgLayer.style.opacity = enabled || !webglReady ? '1' : '0';
  }
  if (webglHost) {
    webglHost.style.opacity = enabled ? '0' : '1';
    webglHost.style.pointerEvents = enabled ? 'none' : 'auto';
  }
  const btn = document.getElementById('btnToggleEco');
  if (btn) {
    btn.classList.toggle('active', enabled);
    btn.textContent = enabled ? '2D Eco: ON' : '2D Eco';
  }
  if (state.globeWorld) {
    try {
      state.globeWorld.controls().autoRotate = !enabled && !document.hidden;
    } catch { /* ignore */ }
  }
  update2dSvgMarkers();
  (window as any).__OVERSIGHT_ECO_MODE__ = ecoMode;
}

function getMidpointAndDistance(lat1: number, lng1: number, lat2: number, lng2: number) {
  const phi1 = lat1 * Math.PI / 180;
  const lambda1 = lng1 * Math.PI / 180;
  const phi2 = lat2 * Math.PI / 180;
  const lambda2 = lng2 * Math.PI / 180;
  const x1 = Math.cos(phi1) * Math.cos(lambda1);
  const y1 = Math.cos(phi1) * Math.sin(lambda1);
  const z1 = Math.sin(phi1);
  const x2 = Math.cos(phi2) * Math.cos(lambda2);
  const y2 = Math.cos(phi2) * Math.sin(lambda2);
  const z2 = Math.sin(phi2);
  const x = (x1 + x2) / 2;
  const y = (y1 + y2) / 2;
  const z = (z1 + z2) / 2;
  const hyp = Math.sqrt(x * x + y * y);
  const midLat = Math.atan2(z, hyp) * 180 / Math.PI;
  const midLng = Math.atan2(y, x) * 180 / Math.PI;
  const dPhi = phi2 - phi1;
  const dLambda = lambda2 - lambda1;
  const a = Math.sin(dPhi / 2) ** 2 + Math.cos(phi1) * Math.cos(phi2) * Math.sin(dLambda / 2) ** 2;
  const distRad = 2 * Math.asin(Math.sqrt(Math.max(0, Math.min(1, a))));
  return { lat: midLat, lng: midLng, distance: distRad };
}

function isArcSelected(d: GlobeArc): boolean {
  const endpoints = getSelectedFlowEndpoints();
  if (!endpoints) {
    return d.flows ? d.flows.some(f => f.id === state.selectedFlowId) : (d.id === state.selectedFlowId);
  }
  if (d.flows) {
    return d.flows.some(f => f.src === endpoints.src && f.dst === endpoints.dst && f.dport === endpoints.dport);
  }
  return (d.src === endpoints.src && d.dst === endpoints.dst && d.dport === endpoints.dport);
}

export function syncGlobeTheme(): void {
  const theme = getActiveTheme();
  update2dSvgMarkers();
  if (!state.globeWorld) return;
  if (theme.name === lastAppliedTheme) return;
  lastAppliedTheme = theme.name;
  state.globeWorld
    .atmosphereColor(theme.atmosphere)
    .polygonCapColor(() => theme.landCap)
    .polygonStrokeColor(() => theme.coast);
  (window as any).__OVERSIGHT_GLOBE_THEME__ = theme.name;
}

export function updateGlobeData(): void {
  update2dSvgMarkers();
  if (!state.globeWorld || ecoMode) return;
  if (state.isGlobeInteracting) {
    state.deferredGlobeUpdate = true;
    return;
  }

  const now = Date.now();
  const throttleDelay = document.hasFocus() ? 160 : 600;
  if (now - lastGlobeUpdate < throttleDelay) {
    if (!updateTimeoutId) {
      updateTimeoutId = setTimeout(() => {
        updateTimeoutId = null;
        updateGlobeData();
      }, throttleDelay - (now - lastGlobeUpdate));
    }
    return;
  }
  if (updateTimeoutId) {
    clearTimeout(updateTimeoutId);
    updateTimeoutId = null;
  }
  lastGlobeUpdate = now;

  requestAnimationFrame(() => {
    const timeNow = Date.now();
    state.activeArcs = state.activeArcs
      .filter(a => (timeNow - a.lastSeen) < 6000 || isArcSelected(a))
      .slice(0, MAX_CONCURRENT_ARCS);

    let globalArcs = getGlobalArcs();
    if (state.selectedFlowId) {
      globalArcs = globalArcs.filter(a => isArcSelected(a));
    }

    const renderArcs = globalArcs.slice(0, MAX_CONCURRENT_ARCS);
    const theme = getActiveTheme();
    const consolidatedMap = new Map<string, any>();

    renderArcs.forEach((a: any) => {
      const coordKey = `${a.startLat.toFixed(2)}-${a.startLng.toFixed(2)}-${a.endLat.toFixed(2)}-${a.endLng.toFixed(2)}`;
      if (!consolidatedMap.has(coordKey)) {
        consolidatedMap.set(coordKey, {
          ...a,
          flows: [a],
          flowCount: 1,
          totalPackets: a.packets || 1,
          totalBytes: a.bytes || 64,
        });
      } else {
        const g = consolidatedMap.get(coordKey)!;
        g.flows!.push(a);
        g.flowCount = (g.flowCount || 1) + 1;
        g.totalPackets = (g.totalPackets || 0) + (a.packets || 1);
        g.totalBytes = (g.totalBytes || 0) + (a.bytes || 64);
        if (a.isAnomaly) g.isAnomaly = true;
      }
    });

    const consolidatedArcs = Array.from(consolidatedMap.values()).slice(0, MAX_CONCURRENT_ARCS);
    consolidatedArcs.forEach((a: any) => {
      if (a.isAnomaly) {
        a.baseColor = a.stage === 'Stage 1' || (a.mse && a.mse > 0.25) ? theme.threatArc : theme.warningArc;
      } else {
        a.baseColor = theme.normalArc;
      }
    });

    state.globeWorld!.arcsData(consolidatedArcs);

    const uniqueLabels = new Map<string, { lat: number; lng: number; text: string; isAnomaly: boolean; flowCount: number }>();
    const seenTexts = new Set<string>(['home_node']);
    const homeKey = `${state.userLat.toFixed(1)}-${state.userLng.toFixed(1)}`;
    renderArcs.forEach((a: any) => {
      const isOutbound = Math.abs(a.startLat - state.userLat) < 0.01 && Math.abs(a.startLng - state.userLng) < 0.01;
      const remoteLat = isOutbound ? a.endLat : a.startLat;
      const remoteLng = isOutbound ? a.endLng : a.startLng;
      const labelId = `${remoteLat.toFixed(1)}-${remoteLng.toFixed(1)}`;
      // Skip separate "Local Host" text label within ~3 degrees of HOME_NODE (keep pulsing ring)
      if (labelId === homeKey) return;
      const txt = a.srcCity || 'Remote Node';
      const txtKey = txt.toLowerCase();
      const nearHome = Math.abs(remoteLat - state.userLat) < 3.0 && Math.abs(remoteLng - state.userLng) < 3.0;
      if (txtKey === 'local host' && nearHome) return;
      if (!uniqueLabels.has(labelId) && !seenTexts.has(txtKey)) {
        seenTexts.add(txtKey);
        uniqueLabels.set(labelId, {
          lat: remoteLat,
          lng: remoteLng,
          text: txt,
          isAnomaly: a.isAnomaly,
          flowCount: 1,
        });
      } else {
        const existing = uniqueLabels.get(labelId) || Array.from(uniqueLabels.values()).find(l => l.text.toLowerCase() === txtKey);
        if (existing) {
          existing.flowCount++;
          if (a.isAnomaly) existing.isAnomaly = true;
        }
      }
    });

    const destLabels = Array.from(uniqueLabels.values())
      .sort((a, b) => {
        if (a.isAnomaly !== b.isAnomaly) return a.isAnomaly ? -1 : 1;
        return (b.flowCount || 0) - (a.flowCount || 0);
      })
      .slice(0, 5);
    const activeAnomalyCount = renderArcs.filter(a => a.isAnomaly).length;
    const hasAnomaly = activeAnomalyCount > 0;

    const labelsArray = [
      {
        lat: state.userLat,
        lng: state.userLng,
        text: 'HOME_NODE',
        isAnomaly: hasAnomaly,
        flowCount: renderArcs.length,
      },
      ...destLabels,
    ];

    // Theme priority: active retraining-mode (violet) and audit-mode (electric blue)
    // must never be overwritten by panic-mode even when activeAnomalyCount >= 3.
    const lockedTheme =
      document.body.classList.contains('retraining-mode') ||
      document.body.classList.contains('audit-mode');
    if (lockedTheme) {
      document.body.classList.remove('panic-mode');
    } else if (activeAnomalyCount >= 3) {
      document.body.classList.add('panic-mode');
    } else {
      document.body.classList.remove('panic-mode');
    }

    const rings = labelsArray
      .filter(l => l.isAnomaly || l.text === 'HOME_NODE')
      .map(l => ({ lat: l.lat, lng: l.lng, isAnomaly: l.isAnomaly }));

    state.globeWorld!.labelsData([]);
    state.globeWorld!.htmlElementsData(labelsArray);
    state.globeWorld!.ringsData(rings);
    syncGlobeTheme();

    (window as any).__OVERSIGHT_GLOBE_STATS__ = {
      polygons: landFeatures.length,
      arcs: consolidatedArcs.length,
      rings: rings.length,
      anomalies: activeAnomalyCount,
      theme: getActiveTheme().name,
      ecoMode,
    };

    const activeTargetId = state.selectedFlowId || (state.lockedOnIp ? `lock-${state.lockedOnIp}` : null);
    if (activeTargetId && activeTargetId !== currentFocusedFlowId && Date.now() > userDragPausedUntil) {
      currentFocusedFlowId = activeTargetId;
      const selectedArc = state.activeArcs.find(a =>
        state.selectedFlowId
          ? isArcSelected(a)
          : a.src === state.lockedOnIp || a.dst === state.lockedOnIp
      );
      if (selectedArc && state.globeWorld) {
        const isStartLocal = Math.abs(selectedArc.startLat - state.userLat) < 0.01 &&
          Math.abs(selectedArc.startLng - state.userLng) < 0.01;
        const remoteLat = isStartLocal ? selectedArc.endLat : selectedArc.startLat;
        const remoteLng = isStartLocal ? selectedArc.endLng : selectedArc.startLng;
        const geoInfo = getMidpointAndDistance(selectedArc.startLat, selectedArc.startLng, selectedArc.endLat, selectedArc.endLng);
        const targetAltitude = 1.2 + (geoInfo.distance / Math.PI) * 1.1;
        triggerGlobeTransition({ lat: remoteLat, lng: remoteLng, altitude: targetAltitude }, 1400);
      }
    } else if (!activeTargetId && currentFocusedFlowId !== null) {
      currentFocusedFlowId = null;
      if (state.globeWorld && Date.now() > userDragPausedUntil) {
        state.globeWorld.controls().autoRotate = true;
      }
    }
  });
}

export function initGlobeViz(): void {
  const globeContainer = document.getElementById('globeViz');
  if (!globeContainer) return;

  // Poster-first: render lightweight offline 2D SVG map immediately underneath WebGL.
  render2dFallbackSvg(globeContainer);

  const reducedMotion =
    typeof window !== 'undefined' &&
    window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
  if (reducedMotion) {
    setEcoMode(true);
    return;
  }

  webglHost = document.createElement('div');
  webglHost.style.cssText = 'position:absolute;inset:0;width:100%;height:100%;z-index:2;';
  globeContainer.appendChild(webglHost);

  // 8-second startup watchdog: fall back cleanly to 2D SVG if WebGL fails to render 2 valid frames.
  let framesRendered = 0;
  const watchdog = setTimeout(() => {
    if (!webglReady) {
      setEcoMode(true);
    }
  }, WEBGL_WATCHDOG_MS);

  try {
    const oceanMaterial = new THREE.MeshPhongMaterial({
      color: new THREE.Color('#060b12'),
      emissive: new THREE.Color('#040910'),
      emissiveIntensity: 0.65,
      shininess: 18,
    });

    const theme = getActiveTheme();
    lastAppliedTheme = theme.name;

    state.globeWorld = Globe()(webglHost)
      .width(globeContainer.clientWidth || window.innerWidth)
      .height(globeContainer.clientHeight || window.innerHeight)
      .globeMaterial(oceanMaterial)
      .backgroundColor('#000000')
      .showGraticules(true)
      .showAtmosphere(true)
      .atmosphereColor(theme.atmosphere)
      .atmosphereAltitude(0.22)
      .polygonsData(landFeatures)
      .polygonAltitude(0.012)
      .polygonCapColor(() => theme.landCap)
      .polygonSideColor(() => '#1b3d44')
      .polygonStrokeColor(() => theme.coast)
      .polygonLabel(() => '')
      .pointOfView({ lat: state.userLat, lng: state.userLng, altitude: 1.9 })
      .arcColor((d: any) => d.baseColor)
      .arcAltitude((d: any) => computeOrbitalAltitude(d.startLat, d.startLng, d.endLat, d.endLng))
      .arcCurveResolution(64)
      .arcCircularResolution(6)
      .arcDashLength((d: any) => d.isAnomaly ? 0.55 : 0.42)
      .arcDashGap((d: any) => d.isAnomaly ? 0.2 : 0.18)
      .arcDashAnimateTime((d: any) => d.isAnomaly ? 1100 : 2200)
      .arcStroke((d: any) => d.isAnomaly ? 0.95 : 0.55)
      .arcsTransitionDuration(0)
      .arcLabel((d: any) => {
        const proc = escapeHtml(d.process_name || 'net-flow');
        const dst = escapeHtml(d.dst || '');
        const city = escapeHtml(d.srcCity || 'Unknown');
        const cc = escapeHtml(d.country || '');
        const loc = cc ? `${city}, ${cc}` : city;
        const port = Number(d.dport) || 0;
        const proto = d.proto === 17 ? 'UDP' : (d.proto === 1 ? 'ICMP' : 'TCP');
        const mse = typeof d.mse === 'number' ? d.mse.toFixed(4) : '0.0000';
        const stage = escapeHtml(d.stage || (d.isAnomaly ? 'Stage 2' : 'Normal'));
        const color = d.isAnomaly ? '#ef4444' : '#5ec7c0';
        return `<div style="background:rgba(6,11,18,0.92);border:1px solid ${color};padding:8px 12px;border-radius:6px;font-family:var(--font-mono,monospace);font-size:11px;color:#f1f5f9;box-shadow:0 8px 24px rgba(0,0,0,0.65);backdrop-filter:blur(8px);">
          <div style="color:${color};font-weight:700;margin-bottom:3px;">${proc} &rarr; ${dst}</div>
          <div>City: ${loc}</div>
          <div>Port/Proto: ${port} / ${proto}</div>
          <div>MSE: ${mse} | ${stage}</div>
        </div>`;
      })
      .onArcClick((arc: GlobeArc) => {
        const flows = arc.flows || [arc];
        const primary = flows[0];
        if ((window as any).selectFlow) (window as any).selectFlow(primary.id);
      })
      .htmlElementsData([])
      .htmlAltitude(0.03)
      .htmlElement((d: any) => {
        const el = document.createElement('div');
        const isHome = d.text === 'HOME_NODE';
        const border = isHome
          ? 'rgba(94, 199, 192, 0.7)'
          : (d.isAnomaly ? 'rgba(239, 68, 68, 0.75)' : 'rgba(56, 189, 248, 0.45)');
        const accent = isHome ? '#5ec7c0' : (d.isAnomaly ? '#f87171' : '#f1f5f9');
        el.textContent = String(d.text || '');
        el.style.cssText = `background:rgba(6,11,18,0.86);border:1px solid ${border};color:${accent};font-size:11px;font-weight:600;padding:2px 6px;border-radius:4px;pointer-events:none;white-space:nowrap;text-shadow:0 1px 2px #000;letter-spacing:0.03em;box-shadow:0 2px 8px rgba(0,0,0,0.6);`;
        return el;
      })
      .ringColor((d: any) => d.isAnomaly ? '#ef4444' : '#5ec7c0')
      .ringMaxRadius((d: any) => d.isAnomaly ? 10 : 3.5)
      .ringPropagationSpeed((d: any) => d.isAnomaly ? 6 : 1.8)
      .ringRepeatPeriod((d: any) => d.isAnomaly ? 700 : 1400);

    // Guard webglcontextlost event
    const canvas = webglHost.querySelector('canvas');
    if (canvas) {
      canvas.addEventListener('webglcontextlost', (e) => {
        e.preventDefault();
        webglReady = false;
        setEcoMode(true);
      });
    }

    // Fade out 2D SVG poster only after >= 2 valid WebGL frames with non-zero dimensions
    const waitFrames = () => {
      if (ecoMode) return;
      const rect = webglHost?.getBoundingClientRect();
      if (rect && rect.width > 50 && rect.height > 50) {
        framesRendered++;
      }
      if (framesRendered >= 2) {
        webglReady = true;
        clearTimeout(watchdog);
        if (svgLayer) svgLayer.style.opacity = '0';
      } else {
        requestAnimationFrame(waitFrames);
      }
    };
    requestAnimationFrame(waitFrames);

    const controls = state.globeWorld.controls();
    controls.autoRotate = true;
    controls.autoRotateSpeed = 0.4;
    controls.addEventListener('start', () => {
      state.isGlobeInteracting = true;
      userDragPausedUntil = Date.now() + USER_DRAG_PAUSE_MS;
      controls.autoRotate = false;
    });
    controls.addEventListener('end', () => {
      state.isGlobeInteracting = false;
      userDragPausedUntil = Date.now() + USER_DRAG_PAUSE_MS;
      if (state.deferredGlobeUpdate) {
        state.deferredGlobeUpdate = false;
        updateGlobeData();
      }
    });

    // GPU idle throttling on tab hidden / window blur
    document.addEventListener('visibilitychange', () => {
      if (!state.globeWorld) return;
      try {
        state.globeWorld.controls().autoRotate = !document.hidden && !ecoMode;
      } catch { /* ignore */ }
    });

    try {
      const scene = state.globeWorld.scene();
      const starCount = 1800;
      const positions = new Float32Array(starCount * 3);
      for (let i = 0; i < starCount * 3; i++) {
        positions[i] = (Math.random() - 0.5) * 1800;
      }
      const geo = new THREE.BufferGeometry();
      geo.setAttribute('position', new THREE.BufferAttribute(positions, 3));
      const mat = new THREE.PointsMaterial({ color: 0x9ad8dc, size: 0.75, transparent: true, opacity: 0.65 });
      scene.add(new THREE.Points(geo, mat));
    } catch { /* skip starfield if unavailable */ }

    // Sync canvas immediately and whenever #globeViz resizes, and center camera on HOME_NODE
    resizeGlobe();
    state.globeWorld.pointOfView({ lat: state.userLat, lng: state.userLng, altitude: 1.9 }, 0);
    const ro = new ResizeObserver(() => resizeGlobe());
    ro.observe(globeContainer);

    (window as any).__OVERSIGHT_GLOBE_STATS__ = {
      polygons: landFeatures.length,
      arcs: 0,
      rings: 0,
      anomalies: 0,
      theme: theme.name,
      ecoMode,
    };
    (window as any).__OVERSIGHT_GLOBE_THEME__ = theme.name;
    (window as any).toggleEcoMode = () => setEcoMode(!ecoMode);
    (window as any).setEcoMode = setEcoMode;
  } catch {
    // WebGL init failure: stay cleanly on 2D SVG map with zero errors thrown.
    clearTimeout(watchdog);
    webglReady = false;
    setEcoMode(true);
    (window as any).toggleEcoMode = () => setEcoMode(!ecoMode);
    (window as any).setEcoMode = setEcoMode;
  }

  setInterval(() => {
    if (!state.globeWorld || state.activeArcs.length === 0) return;
    const now = Date.now();
    const before = state.activeArcs.length;
    state.activeArcs = state.activeArcs.filter(a => (now - a.lastSeen) < 6000 || isArcSelected(a));
    if (state.activeArcs.length !== before) updateGlobeData();
  }, 2500);
}

export function resizeGlobe(): void {
  if (!state.globeWorld) return;
  const container = document.getElementById('globeViz');
  if (!container) return;
  const width = container.clientWidth;
  const height = container.clientHeight;
  if (width <= 0 || height <= 0) return;
  state.globeWorld.width(width);
  state.globeWorld.height(height);
}

window.addEventListener('resize', resizeGlobe);

export function addGlobeArc(data: any, isAnomaly: boolean): void {
  const flowKey = `${data.src}-${data.dst}-${data.dport}`;
  const now = Date.now();
  const existing = state.activeArcs.find(a => a.flowKey === flowKey) as any;
  let currentArc: any;
  let currentIsOutbound = true;

  if (existing) {
    existing.lastSeen = now;
    existing.packets = (existing.packets || 0) + (data.packets || 1);
    existing.bytes = (existing.bytes || 0) + (data.bytes || 64);
    existing.mse = data.reconstruction_error ?? existing.mse ?? 0;
    existing.process_name = data.process_name || existing.process_name;
    existing.stage = data.stage || existing.stage;
    if (isAnomaly) existing.isAnomaly = true;
    currentArc = existing;
    currentIsOutbound = Math.abs(existing.startLat - state.userLat) < 0.01;
  } else {
    let remoteLat: number;
    let remoteLng: number;
    let isLocal = false;

    if (data.geo && (data.geo.lat !== 0 || data.geo.lng !== 0)) {
      remoteLat = data.geo.lat + (Math.random() * 0.6 - 0.3);
      remoteLng = data.geo.lng + (Math.random() * 0.6 - 0.3);
      isLocal = data.geo.country === 'LAN';
    } else if (checkIsLocalConnection(data.src, data.dst)) {
      remoteLat = state.userLat + (Math.random() * 8 - 4);
      remoteLng = state.userLng + (Math.random() * 8 - 4);
      isLocal = true;
    } else {
      return;
    }

    currentIsOutbound = checkIsLocalIp(data.src);
    const startLat = currentIsOutbound ? state.userLat : remoteLat;
    const startLng = currentIsOutbound ? state.userLng : remoteLng;
    const endLat = currentIsOutbound ? remoteLat : state.userLat;
    const endLng = currentIsOutbound ? remoteLng : state.userLng;
    const theme = getActiveTheme();

    currentArc = {
      id: makeId(),
      flowKey,
      startLat,
      startLng,
      endLat,
      endLng,
      altitude: isLocal ? 0.14 : (isAnomaly ? 0.36 : 0.24),
      baseColor: isAnomaly ? theme.threatArc : theme.normalArc,
      src: data.src,
      dst: data.dst,
      dport: data.dport,
      src_host: data.src_host,
      dst_host: data.dst_host,
      process_name: data.process_name || 'net-flow',
      mse: data.reconstruction_error ?? 0,
      stage: data.stage || (isAnomaly ? 'Stage 2' : 'Normal'),
      country: data.geo?.country || '',
      isAnomaly,
      isLocal,
      srcCity: data.geo ? (data.geo.city !== 'Unknown' ? data.geo.city : data.geo.country) : 'Local',
      packets: data.packets || 1,
      bytes: data.bytes || 64,
      time: nowTimeStr(),
      lastSeen: now,
    };

    state.activeArcs.unshift(currentArc);
    if (state.activeArcs.length > MAX_CONCURRENT_ARCS) {
      state.activeArcs.length = MAX_CONCURRENT_ARCS;
    }
  }

  updateGlobeData();

  if (!ecoMode && state.globeWorld && isAnomaly && !state.selectedFlowId && Date.now() > userDragPausedUntil) {
    const remoteLat = currentIsOutbound ? currentArc.endLat : currentArc.startLat;
    const remoteLng = currentIsOutbound ? currentArc.endLng : currentArc.startLng;
    triggerGlobeTransition({ lat: remoteLat, lng: remoteLng, altitude: 1.75 }, 1100);
  }

  import('./ui/render').then(m => m.renderActiveFlowsList());
}

export function triggerGlobeTransition(pov: { lat: number; lng: number; altitude: number }, duration = 1200): void {
  if (!state.globeWorld || state.isGlobeInteracting || ecoMode) return;
  state.isGlobeTransitioning = true;
  state.globeWorld.pointOfView(pov, duration);
  setTimeout(() => { state.isGlobeTransitioning = false; }, duration + 100);
}

export function setHomeCoords(lat: number, lng: number): void {
  state.userLat = lat;
  state.userLng = lng;
  try {
    localStorage.setItem('oversight_home_coords', JSON.stringify({ lat, lng }));
  } catch { /* ignore */ }
  state.globeWorld?.pointOfView({ lat: state.userLat, lng: state.userLng, altitude: 1.9 }, 800);
  updateGlobeData();
}
