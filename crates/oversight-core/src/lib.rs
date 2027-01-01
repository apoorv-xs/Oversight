//! Portable pure-Rust anomaly detection core for OVERSIGHT v2.
//! Compiles cleanly on both native desktop targets and wasm32-unknown-unknown.

pub mod blocklist;
pub mod flow;
pub mod model;
pub mod safety;
pub mod simulator;

pub use blocklist::Blocklist;
pub use flow::{FlowKey, FlowManager, FlowRecord, LIVE_FEATURES, NUM_FEATURES};
pub use model::{
    Activation, AutoencoderEngine, AutoencoderModel, FeatureDeviation, InferenceResult,
    LayerWeights, ModelWeightsFile, ScalerParams,
};
pub use safety::{
    compute_all_driver_pcts, compute_top_drivers, AlertDeduplicator, Allowlist, DedupResult,
    FeatureDriver, ReplayBuffer, SafeRetrainOutcome, SafeRetrainer, DEDUP_COOLDOWN_SECS,
    FACTORY_SEED_LEN, FEATURE_LABELS, RESERVOIR_CAPACITY, UNDO_RING_CAPACITY,
};
pub use simulator::{FlowClass, SimulatedFlow, TrafficSimulator};
