import type { GlobeArc, StreamEvent, FlowEntry, NotificationEntry, AdaptiveStats, WhitelistEntry, GeoLocation } from './types';

export interface AppState {
  notificationHistory: NotificationEntry[];
  unreadCount: number;
  rightPanelFilter: 'ALL' | 'EXTERNAL' | 'LOCAL';
  upperLeftFilter: 'ANOMALIES' | 'SAFE';
  whitelist: WhitelistEntry[];

  // AI Traffic
  isCapturing: boolean;
  socket: any;

  // Globe
  globeWorld: ReturnType<import('globe.gl')['default']> | null;
  activeArcs: GlobeArc[];
  recentFlows: FlowEntry[];
  streamEvents: StreamEvent[];

  // User location
  userLat: number;
  userLng: number;

  selectedFlowId: string | null;
  lockedOnIp: string | null;
  justSelected: boolean;
  isGlobeInteracting: boolean;
  deferredGlobeUpdate: boolean;
  isGlobeTransitioning: boolean;

  // Adaptive / training
  adaptive: AdaptiveStats | null;

  // Radar
  radarSweepInterval: ReturnType<typeof setInterval> | null;

  // Flow timeout (frontend mirror)
  flowTimeout: number;
}

function resolveOfflineHomeCoords(): { lat: number; lng: number } {
  try {
    const saved = typeof localStorage !== 'undefined' ? localStorage.getItem('oversight_home_coords') : null;
    if (saved) {
      const parsed = JSON.parse(saved);
      if (
        typeof parsed?.lat === 'number' &&
        typeof parsed?.lng === 'number' &&
        Math.abs(parsed.lat) <= 90 &&
        Math.abs(parsed.lng) <= 180
      ) {
        return { lat: parsed.lat, lng: parsed.lng };
      }
    }
  } catch { /* ignore */ }
  const tzMap: Record<string, { lat: number; lng: number }> = {
    'Asia/Kolkata': { lat: 12.97, lng: 77.59 },
    'Asia/Calcutta': { lat: 12.97, lng: 77.59 },
    'America/New_York': { lat: 40.71, lng: -74.00 },
    'America/Toronto': { lat: 43.65, lng: -79.38 },
    'America/Chicago': { lat: 41.88, lng: -87.63 },
    'America/Denver': { lat: 39.74, lng: -104.99 },
    'America/Los_Angeles': { lat: 37.77, lng: -122.42 },
    'America/Sao_Paulo': { lat: -23.55, lng: -46.63 },
    'Europe/London': { lat: 51.51, lng: -0.13 },
    'Europe/Dublin': { lat: 53.35, lng: -6.26 },
    'Europe/Paris': { lat: 48.86, lng: 2.35 },
    'Europe/Berlin': { lat: 52.52, lng: 13.40 },
    'Europe/Amsterdam': { lat: 52.37, lng: 4.90 },
    'Europe/Stockholm': { lat: 59.33, lng: 18.07 },
    'Europe/Warsaw': { lat: 52.23, lng: 21.01 },
    'Europe/Zurich': { lat: 47.37, lng: 8.54 },
    'Asia/Dubai': { lat: 25.20, lng: 55.27 },
    'Asia/Singapore': { lat: 1.35, lng: 103.82 },
    'Asia/Tokyo': { lat: 35.68, lng: 139.69 },
    'Asia/Seoul': { lat: 37.57, lng: 126.98 },
    'Asia/Shanghai': { lat: 31.23, lng: 121.47 },
    'Asia/Hong_Kong': { lat: 22.32, lng: 114.17 },
    'Australia/Sydney': { lat: -33.87, lng: 151.21 },
    'Pacific/Auckland': { lat: -36.85, lng: 174.76 },
  };
  try {
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
    if (tz && tzMap[tz]) return tzMap[tz];
    if (tz?.startsWith('America/')) return { lat: 39.83, lng: -98.58 };
    if (tz?.startsWith('Europe/')) return { lat: 50.11, lng: 8.68 };
    if (tz?.startsWith('Asia/')) return { lat: 12.97, lng: 77.59 };
    if (tz?.startsWith('Australia/')) return { lat: -33.87, lng: 151.21 };
  } catch { /* ignore */ }
  // Sensible non-zero fallback (never Null Island 0,0)
  return { lat: 37.77, lng: -122.42 };
}

const initialHome = resolveOfflineHomeCoords();

export const state: AppState = {
  notificationHistory: [],
  unreadCount: 0,
  rightPanelFilter: 'ALL',
  upperLeftFilter: 'ANOMALIES',
  whitelist: [],

  // AI Traffic
  isCapturing: false,
  socket: null,

  // Globe
  globeWorld: null,
  activeArcs: [],
  recentFlows: [],
  streamEvents: [],

  // Offline timezone-derived home location (never Null Island 0,0)
  userLat: initialHome.lat,
  userLng: initialHome.lng,

  selectedFlowId: null,
  lockedOnIp: null,
  justSelected: false,
  isGlobeInteracting: false,
  deferredGlobeUpdate: false,
  isGlobeTransitioning: false,

  adaptive: null,
  radarSweepInterval: null,
  flowTimeout: 5,
};
