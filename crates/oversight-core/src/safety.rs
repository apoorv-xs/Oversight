//! ML safety guardrails, per-feature MSE attribution, deterministic allowlist,
//! and cooldown-based alert deduplication for OVERSIGHT v2.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::blocklist::Blocklist;
use crate::flow::{LIVE_FEATURES, NUM_FEATURES};
use crate::model::{AutoencoderEngine, AutoencoderModel};
use crate::simulator::{FlowClass, TrafficSimulator};

pub const RESERVOIR_CAPACITY: usize = 512;
pub const FACTORY_SEED_LEN: usize = 64;
pub const UNDO_RING_CAPACITY: usize = 5;
pub const DEDUP_COOLDOWN_SECS: u64 = 300;

/// Human-readable labels matching exact `LIVE_FEATURES` ordering.
pub const FEATURE_LABELS: [&str; NUM_FEATURES] = [
    "Flow Duration",
    "Source Packets",
    "Dest Packets",
    "Source Bytes",
    "Dest Bytes",
    "Packet Rate",
    "Source TTL",
    "Dest TTL",
    "Source Load (bps)",
    "Dest Load (bps)",
    "Source TCP Window",
    "Dest TCP Window",
    "Mean Src Pkt Size",
    "Mean Dst Pkt Size",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureDriver {
    pub feature: String,
    pub label: String,
    pub pct: f32,
    pub direction: String,
    pub mse: f32,
    pub raw_value: f32,
}

/// Compute normalized per-feature squared residual attribution with zero extra
/// forward passes. Returns the top 3 contributors sorted descending by `pct`.
pub fn compute_top_drivers(
    scaled: &[f32; NUM_FEATURES],
    reconstructed: &[f32; NUM_FEATURES],
    raw: &[f32; NUM_FEATURES],
) -> Vec<FeatureDriver> {
    let mut errors = [0.0f32; NUM_FEATURES];
    let mut sum = 0.0f32;
    for i in 0..NUM_FEATURES {
        let diff = scaled[i] - reconstructed[i];
        let sq = diff * diff;
        errors[i] = sq;
        sum += sq;
    }
    let denom = sum + 1e-8;

    let mut drivers: Vec<FeatureDriver> = (0..NUM_FEATURES)
        .map(|i| FeatureDriver {
            feature: LIVE_FEATURES[i].to_string(),
            label: FEATURE_LABELS[i].to_string(),
            pct: (errors[i] / denom) * 100.0,
            direction: if scaled[i] >= reconstructed[i] {
                "high".to_string()
            } else {
                "low".to_string()
            },
            mse: errors[i],
            raw_value: raw[i],
        })
        .collect();

    drivers.sort_by(|a, b| b.pct.partial_cmp(&a.pct).unwrap_or(std::cmp::Ordering::Equal));
    drivers.truncate(3);
    drivers
}

/// Compute full 14-feature attribution percentages (useful for unit tests).
pub fn compute_all_driver_pcts(
    scaled: &[f32; NUM_FEATURES],
    reconstructed: &[f32; NUM_FEATURES],
) -> [f32; NUM_FEATURES] {
    let mut errors = [0.0f32; NUM_FEATURES];
    let mut sum = 0.0f32;
    for i in 0..NUM_FEATURES {
        let diff = scaled[i] - reconstructed[i];
        errors[i] = diff * diff;
        sum += errors[i];
    }
    let denom = sum + 1e-8;
    let mut pcts = [0.0f32; NUM_FEATURES];
    for i in 0..NUM_FEATURES {
        pcts[i] = (errors[i] / denom) * 100.0;
    }
    pcts
}

/// Experience Replay Reservoir Buffer using Vitter's Algorithm R (`N = 512`)
/// plus an immutable 64-flow factory seed slice.
#[derive(Debug, Clone)]
pub struct ReplayBuffer {
    factory_seed: Vec<[f32; NUM_FEATURES]>,
    reservoir: Vec<[f32; NUM_FEATURES]>,
    seen: u64,
    rng_state: u64,
}

impl Default for ReplayBuffer {
    fn default() -> Self {
        Self::with_factory_seed(0xA5A5_1234_5678_90EF)
    }
}

impl ReplayBuffer {
    pub fn with_factory_seed(seed: u64) -> Self {
        let mut sim = TrafficSimulator::new(seed);
        let mut factory_seed = Vec::with_capacity(FACTORY_SEED_LEN);
        for i in 0..FACTORY_SEED_LEN {
            let class = if i % 3 == 0 {
                FlowClass::NormalDns
            } else {
                FlowClass::NormalHttps
            };
            factory_seed.push(sim.generate(class).features);
        }
        Self {
            factory_seed,
            reservoir: Vec::with_capacity(RESERVOIR_CAPACITY),
            seen: 0,
            rng_state: if seed == 0 { 1 } else { seed },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.rng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng_state = x;
        x
    }

    /// Observe a benign normal flow using Vitter's Algorithm R.
    pub fn observe_normal(&mut self, flow: [f32; NUM_FEATURES]) {
        self.seen += 1;
        if self.reservoir.len() < RESERVOIR_CAPACITY {
            self.reservoir.push(flow);
        } else {
            let j = (self.next_u64() % self.seen) as usize;
            if j < RESERVOIR_CAPACITY {
                self.reservoir[j] = flow;
            }
        }
    }

    /// Build a mixed mini-batch: 1 copy of `x_new` + up to 31 uniformly sampled
    /// benign flows drawn from the immutable factory seed + reservoir.
    pub fn build_mixed_batch(&mut self, x_new: [f32; NUM_FEATURES]) -> Vec<[f32; NUM_FEATURES]> {
        let mut batch = Vec::with_capacity(32);
        batch.push(x_new);
        let total = self.factory_seed.len() + self.reservoir.len();
        for _ in 0..31 {
            let idx = (self.next_u64() as usize) % total;
            if idx < self.factory_seed.len() {
                batch.push(self.factory_seed[idx]);
            } else {
                batch.push(self.reservoir[idx - self.factory_seed.len()]);
            }
        }
        batch
    }

    /// Holdout evaluation slice combining the immutable factory seed and up to
    /// 64 reservoir entries.
    pub fn holdout_flows(&self) -> Vec<[f32; NUM_FEATURES]> {
        let mut out = self.factory_seed.clone();
        out.extend(self.reservoir.iter().take(64).copied());
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeRetrainOutcome {
    pub old_mse: f32,
    pub new_mse: f32,
    pub threshold: f32,
    pub holdout_before: f32,
    pub holdout_after: f32,
    pub steps_run: usize,
    pub swapped: bool,
    pub rejected_reason: Option<String>,
    pub undo_depth: usize,
}

/// Safe online retraining controller guarding against catastrophic forgetting.
pub struct SafeRetrainer {
    factory_baseline: Arc<AutoencoderModel>,
    undo_ring: VecDeque<Arc<AutoencoderModel>>,
    replay: ReplayBuffer,
}

impl SafeRetrainer {
    pub fn new(factory_baseline: Arc<AutoencoderModel>) -> Self {
        Self {
            factory_baseline,
            undo_ring: VecDeque::with_capacity(UNDO_RING_CAPACITY),
            replay: ReplayBuffer::default(),
        }
    }

    pub fn observe_normal(&mut self, flow: [f32; NUM_FEATURES]) {
        self.replay.observe_normal(flow);
    }

    pub fn undo_depth(&self) -> usize {
        self.undo_ring.len()
    }

    fn avg_mse(model: &AutoencoderModel, flows: &[[f32; NUM_FEATURES]]) -> f32 {
        if flows.is_empty() {
            return 0.0;
        }
        let sum: f32 = flows.iter().map(|f| model.score_raw(f).mse).sum();
        sum / flows.len() as f32
    }

    /// Safely fine-tune on `x_new` mixed with replay samples under:
    /// - K = 5 max Adam steps, early-stop at `threshold * 0.85`
    /// - Global L2 gradient clipping (`g_max = 1.0`)
    /// - L2 weight anchoring to immutable factory weights (`lambda = 1e-3`)
    /// - Holdout gate rejecting `> 5%` degradation or NaN/Inf weights
    pub fn retrain_normal_flow(
        &mut self,
        engine: &AutoencoderEngine,
        x_new: [f32; NUM_FEATURES],
        sensitivity_mult: f32,
    ) -> SafeRetrainOutcome {
        let current = engine.snapshot();
        let eff_threshold = current.threshold * sensitivity_mult;
        let old_mse = current.score_raw(&x_new).mse;
        let holdout = self.replay.holdout_flows();
        let holdout_before = Self::avg_mse(&current, &holdout);

        let mixed_batch = self.replay.build_mixed_batch(x_new);
        let target_mse = eff_threshold * 0.85;

        let (candidate, steps_run) = current.safe_fine_tune_adam(
            &x_new,
            &mixed_batch,
            &self.factory_baseline,
            5,
            0.004,
            1.0,
            1e-3,
            target_mse,
        );

        if candidate.has_nan_or_inf() {
            return SafeRetrainOutcome {
                old_mse,
                new_mse: old_mse,
                threshold: eff_threshold,
                holdout_before,
                holdout_after: holdout_before,
                steps_run,
                swapped: false,
                rejected_reason: Some("Rejected: NaN/Inf detected in candidate weights".to_string()),
                undo_depth: self.undo_ring.len(),
            };
        }

        let holdout_after = Self::avg_mse(&candidate, &holdout);
        let new_mse = candidate.score_raw(&x_new).mse;

        let degraded = holdout_before > 0.0
            && holdout_after > holdout_before * 1.05
            && (holdout_after - holdout_before) > 1e-5;
        if degraded {
            return SafeRetrainOutcome {
                old_mse,
                new_mse: old_mse,
                threshold: eff_threshold,
                holdout_before,
                holdout_after,
                steps_run,
                swapped: false,
                rejected_reason: Some(format!(
                    "Rejected: holdout MSE degraded > 5% ({holdout_before:.6} -> {holdout_after:.6})"
                )),
                undo_depth: self.undo_ring.len(),
            };
        }

        // Push previous snapshot onto 5-slot undo ring and hot-swap atomically
        if self.undo_ring.len() >= UNDO_RING_CAPACITY {
            self.undo_ring.pop_front();
        }
        self.undo_ring.push_back(current);
        engine.store_snapshot(Arc::new(candidate));

        SafeRetrainOutcome {
            old_mse,
            new_mse,
            threshold: eff_threshold,
            holdout_before,
            holdout_after,
            steps_run,
            swapped: true,
            rejected_reason: None,
            undo_depth: self.undo_ring.len(),
        }
    }

    /// Restore the most recent snapshot from the 5-slot undo ring.
    pub fn undo_last_retrain(&mut self, engine: &AutoencoderEngine) -> bool {
        if let Some(prev) = self.undo_ring.pop_back() {
            engine.store_snapshot(prev);
            true
        } else {
            false
        }
    }

    /// Atomically restore the immutable factory baseline weights.
    pub fn reset_to_baseline(&mut self, engine: &AutoencoderEngine) {
        self.undo_ring.clear();
        engine.store_snapshot(self.factory_baseline.clone());
    }
}

/// Deterministic allowlist separate from neural retraining.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Allowlist {
    pub processes: HashSet<String>,
    pub ip_entries: Vec<String>,
    #[serde(skip)]
    compiled: Blocklist,
}

impl Allowlist {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_process(&mut self, name: &str) {
        let norm = name.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            self.processes.insert(norm);
        }
    }

    pub fn remove_process(&mut self, name: &str) {
        self.processes.remove(&name.trim().to_ascii_lowercase());
    }

    pub fn add_ip_or_cidr(&mut self, entry: &str) -> bool {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            return false;
        }
        let mut bl = Blocklist::new();
        if !bl.insert_entry(trimmed) {
            return false;
        }
        if !self.ip_entries.iter().any(|e| e == trimmed) {
            self.ip_entries.push(trimmed.to_string());
        }
        self.compiled = Blocklist::from_netset(&self.ip_entries.join("\n"));
        true
    }

    pub fn remove_ip_or_cidr(&mut self, entry: &str) {
        let trimmed = entry.trim();
        self.ip_entries.retain(|e| e != trimmed);
        self.compiled = Blocklist::from_netset(&self.ip_entries.join("\n"));
    }

    pub fn is_allowed(&self, process_name: &str, src: IpAddr, dst: IpAddr) -> bool {
        if !process_name.is_empty()
            && self.processes.contains(&process_name.trim().to_ascii_lowercase())
        {
            return true;
        }
        // Check raw prefix match even for private IPs
        self.matches_raw(src) || self.matches_raw(dst)
    }

    fn matches_raw(&self, ip: IpAddr) -> bool {
        for entry in &self.ip_entries {
            if let Some((ip_part, prefix_part)) = entry.split_once('/') {
                let Ok(prefix) = prefix_part.parse::<u8>() else {
                    continue;
                };
                match (ip, ip_part.parse::<IpAddr>()) {
                    (IpAddr::V4(v4), Ok(IpAddr::V4(net))) if prefix <= 32 => {
                        let mask = if prefix == 0 { 0u32 } else { u32::MAX << (32 - prefix) };
                        if (u32::from(v4) & mask) == (u32::from(net) & mask) {
                            return true;
                        }
                    }
                    (IpAddr::V6(v6), Ok(IpAddr::V6(net))) if prefix <= 128 => {
                        let mask = if prefix == 0 { 0u128 } else { u128::MAX << (128 - prefix) };
                        if (u128::from(v6) & mask) == (u128::from(net) & mask) {
                            return true;
                        }
                    }
                    _ => {}
                }
            } else if entry.parse::<IpAddr>().ok() == Some(ip) {
                return true;
            }
        }
        false
    }
}

#[derive(Debug, Clone)]
struct DedupRecord {
    last_emit_s: u64,
    hit_count: u64,
    peak_mse: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DedupResult {
    pub should_emit: bool,
    pub hit_count: u64,
    pub peak_mse: f32,
}

/// Cooldown-based alert deduplicator (5-minute window) keyed by
/// `(process_name, dst_ip, dst_port)`.
#[derive(Debug, Clone)]
pub struct AlertDeduplicator {
    cooldown_s: u64,
    entries: HashMap<(String, String, u16), DedupRecord>,
}

impl Default for AlertDeduplicator {
    fn default() -> Self {
        Self::new(DEDUP_COOLDOWN_SECS)
    }
}

impl AlertDeduplicator {
    pub fn new(cooldown_s: u64) -> Self {
        Self {
            cooldown_s,
            entries: HashMap::new(),
        }
    }

    pub fn record(&mut self, process: &str, dst_ip: &str, dst_port: u16, mse: f32, now_s: u64) -> DedupResult {
        let key = (process.to_string(), dst_ip.to_string(), dst_port);
        if let Some(rec) = self.entries.get_mut(&key) {
            rec.hit_count += 1;
            if mse > rec.peak_mse {
                rec.peak_mse = mse;
            }
            if now_s.saturating_sub(rec.last_emit_s) >= self.cooldown_s {
                rec.last_emit_s = now_s;
                DedupResult {
                    should_emit: true,
                    hit_count: rec.hit_count,
                    peak_mse: rec.peak_mse,
                }
            } else {
                DedupResult {
                    should_emit: false,
                    hit_count: rec.hit_count,
                    peak_mse: rec.peak_mse,
                }
            }
        } else {
            self.entries.insert(
                key,
                DedupRecord {
                    last_emit_s: now_s,
                    hit_count: 1,
                    peak_mse: mse,
                },
            );
            DedupResult {
                should_emit: true,
                hit_count: 1,
                peak_mse: mse,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const MODEL_JSON: &str = include_str!("../../../assets/model_weights.json");

    #[test]
    fn retrain_50x_stays_stable_and_preserves_attack_recall() {
        let factory = Arc::new(AutoencoderModel::from_json(MODEL_JSON).unwrap());
        let engine = AutoencoderEngine::new((*factory).clone());
        let mut retrainer = SafeRetrainer::new(factory.clone());
        let mut sim = TrafficSimulator::new(777);

        let syn_attack = sim.generate(FlowClass::SynScan).features;
        let icmp_attack = sim.generate(FlowClass::IcmpFlood).features;

        for i in 0..50 {
            let flow = if i % 2 == 0 {
                sim.generate(FlowClass::P2pSync).features
            } else {
                sim.generate(FlowClass::NormalHttps).features
            };
            let res = retrainer.retrain_normal_flow(&engine, flow, 1.0);
            assert!(res.old_mse.is_finite() && res.new_mse.is_finite());
            assert!(!engine.snapshot().has_nan_or_inf());
            retrainer.observe_normal(flow);
        }

        // Verify recall did NOT collapse on real attacks
        let syn_mse = engine.score_raw(&syn_attack).mse;
        let icmp_mse = engine.score_raw(&icmp_attack).mse;
        let thresh = engine.snapshot().threshold;
        assert!(
            syn_mse > thresh,
            "SYN scan recall collapsed: syn_mse={syn_mse} <= thresh={thresh}"
        );
        assert!(
            icmp_mse > thresh,
            "ICMP flood recall collapsed: icmp_mse={icmp_mse} <= thresh={thresh}"
        );

        // Undo & reset must succeed cleanly
        let _ = retrainer.undo_last_retrain(&engine);
        retrainer.reset_to_baseline(&engine);
        assert_eq!(retrainer.undo_depth(), 0);
    }

    #[test]
    fn per_feature_attribution_sums_to_100_and_ranks_perturbation_first() {
        let scaled = [0.1f32; NUM_FEATURES];
        let mut reconstructed = [0.1f32; NUM_FEATURES];
        reconstructed[5] = 0.95; // perturb "rate" heavily
        reconstructed[1] = 0.25; // mild perturbation

        let pcts = compute_all_driver_pcts(&scaled, &reconstructed);
        let total: f32 = pcts.iter().sum();
        assert!((total - 100.0).abs() < 0.05, "expected sum ~100%, got {total}");

        let top = compute_top_drivers(&scaled, &reconstructed, &scaled);
        assert_eq!(top.len(), 3);
        assert_eq!(top[0].feature, "rate");
        assert_eq!(top[0].label, "Packet Rate");
        assert_eq!(top[0].direction, "low");
    }

    #[test]
    fn allowlist_suppression_and_alert_dedup_cooldown() {
        let mut al = Allowlist::new();
        al.add_process("trusted.exe");
        assert!(al.add_ip_or_cidr("203.0.113.0/24"));

        let pub_ip = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let cidr_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));
        assert!(al.is_allowed("TRUSTED.EXE", pub_ip, pub_ip));
        assert!(al.is_allowed("other.exe", pub_ip, cidr_ip));
        assert!(!al.is_allowed("other.exe", pub_ip, pub_ip));
        assert!(!al.add_ip_or_cidr("999.999.999.999/99"));

        al.remove_process("trusted.exe");
        al.remove_ip_or_cidr("203.0.113.0/24");
        assert!(!al.is_allowed("TRUSTED.EXE", pub_ip, pub_ip));
        assert!(!al.is_allowed("other.exe", pub_ip, cidr_ip));

        let mut dedup = AlertDeduplicator::new(300);
        let r1 = dedup.record("nmap.exe", "198.51.100.5", 443, 0.4, 100);
        assert!(r1.should_emit && r1.hit_count == 1 && (r1.peak_mse - 0.4).abs() < 1e-6);

        let r2 = dedup.record("nmap.exe", "198.51.100.5", 443, 0.9, 150);
        assert!(!r2.should_emit && r2.hit_count == 2 && (r2.peak_mse - 0.9).abs() < 1e-6);

        let r3 = dedup.record("nmap.exe", "198.51.100.5", 443, 0.5, 405);
        assert!(r3.should_emit && r3.hit_count == 3 && (r3.peak_mse - 0.9).abs() < 1e-6);
    }
}
