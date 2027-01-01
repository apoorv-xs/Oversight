//! Browser WASM engine exposing the pure-Rust OVERSIGHT v2 autoencoder,
//! FireHOL Stage 1 blocklist, traffic simulator, per-feature attribution,
//! alert deduplication, and safe Adam hot-swap retrainer via wasm-bindgen.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use oversight_core::blocklist::Blocklist;
use oversight_core::flow::NUM_FEATURES;
use oversight_core::model::{AutoencoderEngine, AutoencoderModel};
use oversight_core::safety::{
    compute_top_drivers, AlertDeduplicator, FeatureDriver, SafeRetrainer,
};
use oversight_core::simulator::{FlowClass, SimulatedFlow, TrafficSimulator};
use serde::Serialize;
use wasm_bindgen::prelude::*;

const EMBEDDED_MODEL_JSON: &str = include_str!("../../../assets/model_weights.json");

const EMBEDDED_FIREHOL: &str = "\
# Embedded FireHOL baseline sample for browser WASM demo
185.220.101.1
198.51.100.0/24
203.0.113.0/24
";

#[derive(Debug, Clone, Serialize)]
pub struct GeoDto {
    pub lat: f32,
    pub lng: f32,
    pub city: String,
    pub country: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct WasmFlowDto {
    pub timestamp: String,
    pub duration: f32,
    pub packets: u32,
    pub bytes: u32,
    pub src: String,
    pub src_host: String,
    pub dst: String,
    pub dst_host: String,
    pub sport: u16,
    pub dport: u16,
    pub proto: u8,
    pub process_name: String,
    pub alert_type: String,
    pub stage: String,
    pub is_anomaly: bool,
    pub is_blocklist: bool,
    pub reconstruction_error: f32,
    pub top_drivers: Vec<FeatureDriver>,
    pub hit_count: u64,
    pub peak_mse: f32,
    pub raw_features: Vec<f32>,
    pub geo: GeoDto,
}

#[derive(Debug, Clone, Serialize)]
pub struct WasmTickDto {
    pub flows: Vec<WasmFlowDto>,
    pub mode: String,
    pub status_note: String,
    pub total_packets: u64,
    pub active_flows: usize,
    pub ai_anomalies: u64,
    pub blocklist_hits: u64,
    pub threshold: f32,
    pub baseline_flows: u64,
    pub adaptive_pct: f32,
    pub is_capturing: bool,
    pub audit_score: u8,
    pub undo_depth: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct DemoHostAuditDto {
    pub score: u8,
    pub mode: String,
    pub fw_domain: bool,
    pub fw_private: bool,
    pub fw_public: bool,
    pub uac_enabled: bool,
    pub is_elevated: bool,
    pub risky_ports: Vec<u16>,
    pub total_sockets: usize,
    pub notes: Vec<String>,
}

fn lookup_demo_geo(ip: IpAddr) -> GeoDto {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_private() || v4.is_loopback() || v4.is_link_local() {
                return geo(8.5241, 76.9366, "Local Host", "LAN");
            }
            match v4.octets() {
                [1, 1, 1, _] | [1, 0, 0, _] => geo(37.7749, -122.4194, "San Francisco", "US"),
                [8, 8, 8, _] | [8, 8, 4, _] => geo(37.4220, -122.0841, "Mountain View", "US"),
                [93, 184, 216, _] => geo(34.0522, -118.2437, "Los Angeles", "US"),
                [198, 51, 100, _] => geo(52.5200, 13.4050, "Berlin", "DE"),
                [203, 0, 113, _] => geo(55.7558, 37.6173, "Moscow", "RU"),
                [185, 220, 101, _] => geo(50.1109, 8.6821, "Frankfurt", "DE"),
                [172, 16, _, _] => geo(48.8566, 2.3522, "Paris", "FR"),
                [104, _, _, _] => geo(51.5072, -0.1276, "London", "GB"),
                [140, 82, _, _] => geo(37.7820, -122.3910, "San Francisco", "US"),
                _ => {
                    let b = v4.octets();
                    let h = ((b[0] as usize) * 31 + (b[1] as usize) * 17 + (b[3] as usize)) % 7;
                    let table = [
                        (35.6762, 139.6503, "Tokyo", "JP"),
                        (1.3521, 103.8198, "Singapore", "SG"),
                        (51.5072, -0.1276, "London", "GB"),
                        (40.7128, -74.0060, "New York", "US"),
                        (50.1109, 8.6821, "Frankfurt", "DE"),
                        (19.0760, 72.8777, "Mumbai", "IN"),
                        (-33.8688, 151.2093, "Sydney", "AU"),
                    ];
                    let (lat, lng, city, cc) = table[h];
                    geo(lat, lng, city, cc)
                }
            }
        }
        IpAddr::V6(_) => geo(37.7749, -122.4194, "IPv6 Edge", "US"),
    }
}

fn geo(lat: f32, lng: f32, city: &str, country: &str) -> GeoDto {
    GeoDto {
        lat,
        lng,
        city: city.to_string(),
        country: country.to_string(),
    }
}

fn demo_process_name(class: FlowClass, tick: u64) -> &'static str {
    match class {
        FlowClass::NormalHttps => match tick % 3 {
            0 => "chrome.exe",
            1 => "code.exe",
            _ => "discord.exe",
        },
        FlowClass::NormalDns => "svchost.exe",
        FlowClass::SynScan => "nmap-probe.exe",
        FlowClass::IcmpFlood => "icmp-flooder.exe",
        FlowClass::PortSweep => "scanner.exe",
        FlowClass::P2pSync => "p2p-sync.exe",
    }
}

#[wasm_bindgen]
pub struct OversightWasmEngine {
    engine: AutoencoderEngine,
    retrainer: SafeRetrainer,
    dedup: AlertDeduplicator,
    blocklist: Blocklist,
    simulator: TrafficSimulator,
    pending: VecDeque<SimulatedFlow>,
    tick: u64,
    total_packets: u64,
    active_flows: usize,
    ai_anomalies: u64,
    blocklist_hits: u64,
    sensitivity_mult: f32,
}

#[wasm_bindgen]
impl OversightWasmEngine {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<OversightWasmEngine, JsValue> {
        let factory = Arc::new(
            AutoencoderModel::from_json(EMBEDDED_MODEL_JSON)
                .map_err(|e| JsValue::from_str(&format!("Model load failed: {e}")))?,
        );
        let engine = AutoencoderEngine::new((*factory).clone());
        let retrainer = SafeRetrainer::new(factory);
        let dedup = AlertDeduplicator::default();
        let blocklist = Blocklist::from_netset(EMBEDDED_FIREHOL);
        let simulator = TrafficSimulator::default();
        Ok(Self {
            engine,
            retrainer,
            dedup,
            blocklist,
            simulator,
            pending: VecDeque::with_capacity(32),
            tick: 0,
            total_packets: 0,
            active_flows: 0,
            ai_anomalies: 0,
            blocklist_hits: 0,
            sensitivity_mult: 1.0,
        })
    }

    pub fn set_sensitivity(&mut self, preset: &str) {
        self.sensitivity_mult = match preset {
            "aggressive" => 0.72,
            "conservative" => 1.45,
            _ => 1.0,
        };
    }

    pub fn reset_baseline(&mut self) -> Result<(), JsValue> {
        self.retrainer.reset_to_baseline(&self.engine);
        Ok(())
    }

    pub fn reset_to_baseline(&mut self) -> Result<(), JsValue> {
        self.retrainer.reset_to_baseline(&self.engine);
        Ok(())
    }

    pub fn undo_last_retrain(&mut self) -> bool {
        self.retrainer.undo_last_retrain(&self.engine)
    }

    pub fn tick_demo(&mut self) -> String {
        let mut out_flows: Vec<WasmFlowDto> = Vec::new();
        let mut batch: Vec<SimulatedFlow> = Vec::new();

        while let Some(f) = self.pending.pop_front() {
            batch.push(f);
            if batch.len() >= 4 {
                break;
            }
        }
        if batch.is_empty() {
            batch.push(self.simulator.next_flow());
        }

        let eff_threshold = self.engine.snapshot().threshold * self.sensitivity_mult;

        for mut sim in batch {
            self.tick += 1;
            if sim.class == FlowClass::NormalHttps && (self.tick % 4 == 0) {
                sim.key.dst = IpAddr::V4(Ipv4Addr::new(104, 16, 132, 229));
            } else if sim.class == FlowClass::NormalHttps && (self.tick % 4 == 2) {
                sim.key.dst = IpAddr::V4(Ipv4Addr::new(140, 82, 121, 3));
            }

            let s1 = self.blocklist.is_malicious(sim.key.src)
                || self.blocklist.is_malicious(sim.key.dst);
            let inf = self.engine.score_raw(&sim.features);
            let is_ai_anom = inf.mse > eff_threshold;
            let is_anom = s1 || is_ai_anom;

            if !is_anom {
                self.retrainer.observe_normal(sim.features);
            }

            let top_drivers = compute_top_drivers(&inf.scaled, &inf.reconstructed, &sim.features);
            let proc_name = demo_process_name(sim.class, self.tick).to_string();
            let dst_str = sim.key.dst.to_string();
            let dedup_res = if is_anom {
                self.dedup.record(&proc_name, &dst_str, sim.key.dport, inf.mse, self.tick)
            } else {
                oversight_core::safety::DedupResult {
                    should_emit: true,
                    hit_count: 1,
                    peak_mse: inf.mse,
                }
            };

            let pkts = (sim.features[1] + sim.features[2]) as u32;
            let bytes = (sim.features[3] + sim.features[4]) as u32;
            self.total_packets += pkts.max(1) as u64;
            self.active_flows = (self.active_flows + 1).min(999);
            if s1 {
                self.blocklist_hits += 1;
            } else if is_ai_anom {
                self.ai_anomalies += 1;
            }

            let geo_loc = lookup_demo_geo(sim.key.dst);
            let alert_type = if s1 {
                "Known Malicious IP (Stage 1)".to_string()
            } else if is_ai_anom {
                match sim.class {
                    FlowClass::SynScan => "SYN Port Scan (Stage 2)".to_string(),
                    FlowClass::IcmpFlood => "ICMP Flood Burst (Stage 2)".to_string(),
                    FlowClass::PortSweep => "Horizontal Port Sweep (Stage 2)".to_string(),
                    FlowClass::P2pSync => "High-Volume P2P Sync (Stage 2)".to_string(),
                    _ => "AI Behavioral Anomaly (Stage 2)".to_string(),
                }
            } else {
                "Normal Flow".to_string()
            };

            out_flows.push(WasmFlowDto {
                timestamp: format!("{}", self.tick),
                duration: sim.features[0],
                packets: pkts.max(1),
                bytes,
                src: sim.key.src.to_string(),
                src_host: sim.key.src.to_string(),
                dst: dst_str.clone(),
                dst_host: dst_str,
                sport: sim.key.sport,
                dport: sim.key.dport,
                proto: sim.key.proto,
                process_name: proc_name,
                alert_type,
                stage: if s1 { "Stage 1".to_string() } else { "Stage 2".to_string() },
                is_anomaly: is_anom,
                is_blocklist: s1,
                reconstruction_error: inf.mse,
                top_drivers,
                hit_count: dedup_res.hit_count,
                peak_mse: dedup_res.peak_mse,
                raw_features: sim.features.to_vec(),
                geo: geo_loc,
            });
        }

        let tick = WasmTickDto {
            flows: out_flows,
            mode: "DEMO".to_string(),
            status_note: "Browser WASM Live Demo (14-8-4-8-14 Autoencoder)".to_string(),
            total_packets: self.total_packets,
            active_flows: self.active_flows,
            ai_anomalies: self.ai_anomalies,
            blocklist_hits: self.blocklist_hits,
            threshold: eff_threshold,
            baseline_flows: 21279,
            adaptive_pct: 100.0,
            is_capturing: true,
            audit_score: 92,
            undo_depth: self.retrainer.undo_depth(),
        };

        serde_json::to_string(&tick).unwrap_or_else(|_| "{}".to_string())
    }

    pub fn simulate_attack(&mut self, kind: &str) {
        let class = match kind {
            "syn_scan" => FlowClass::SynScan,
            "icmp_flood" => FlowClass::IcmpFlood,
            "port_sweep" => FlowClass::PortSweep,
            "p2p_sync" => FlowClass::P2pSync,
            _ => FlowClass::SynScan,
        };
        let count = match class {
            FlowClass::SynScan | FlowClass::PortSweep => 3,
            _ => 2,
        };
        for _ in 0..count {
            let mut f = self.simulator.generate(class);
            if class == FlowClass::P2pSync {
                f.key.dst = IpAddr::V4(Ipv4Addr::new(172, 16, 0, 55));
            }
            self.pending.push_back(f);
        }
    }

    /// Run guarded online retraining (replay reservoir + L2 anchoring +
    /// holdout gate + undo ring) and hot-swap via ArcSwap.
    pub fn retrain_normal_flow(&mut self, features_json: &str) -> String {
        let parsed: Result<Vec<f32>, _> = serde_json::from_str(features_json);
        let features = match parsed {
            Ok(v) if v.len() == NUM_FEATURES => {
                let mut arr = [0.0f32; NUM_FEATURES];
                arr.copy_from_slice(&v);
                arr
            }
            _ => {
                let mut sim = TrafficSimulator::new(42);
                sim.generate(FlowClass::P2pSync).features
            }
        };

        let outcome = self
            .retrainer
            .retrain_normal_flow(&self.engine, features, self.sensitivity_mult);
        serde_json::to_string(&outcome).unwrap_or_else(|_| "{}".to_string())
    }

    pub fn run_demo_host_audit(&self) -> String {
        let dto = DemoHostAuditDto {
            score: 92,
            mode: "BROWSER DEMO".to_string(),
            fw_domain: true,
            fw_private: true,
            fw_public: true,
            uac_enabled: true,
            is_elevated: false,
            risky_ports: Vec::new(),
            total_sockets: 64,
            notes: vec![
                "BROWSER DEMO: simulated host posture".to_string(),
                "Download Windows app for live Win32/COM Firewall & Process Attribution".to_string(),
            ],
        };
        serde_json::to_string(&dto).unwrap_or_else(|_| "{}".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_safe_retrain_returns_outcome_and_supports_undo() {
        let mut engine = OversightWasmEngine::new().expect("init wasm engine");
        let mut sim = TrafficSimulator::new(99);
        let p2p = sim.generate(FlowClass::P2pSync);
        let json = serde_json::to_string(&p2p.features.to_vec()).unwrap();
        let raw_res = engine.retrain_normal_flow(&json);
        let val: serde_json::Value = serde_json::from_str(&raw_res).unwrap();
        assert!(val["old_mse"].as_f64().unwrap().is_finite());
        assert!(val["new_mse"].as_f64().unwrap().is_finite());
        if val["swapped"].as_bool().unwrap() {
            assert!(engine.undo_last_retrain());
        }
        engine.reset_to_baseline().unwrap();
    }
}
