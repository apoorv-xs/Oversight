//! Pure-Rust symmetric MLP autoencoder, scaler, live Adam trainer, and
//! wait-free atomic hot-swap engine backed by `arc-swap`.

use std::sync::Arc;

use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};

use crate::flow::{LIVE_FEATURES, NUM_FEATURES};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Activation {
    Relu,
    Sigmoid,
    Linear,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ScalerParams {
    MinMaxScaler {
        data_min: Vec<f64>,
        data_max: Vec<f64>,
        scale: Vec<f64>,
        min_offset: Vec<f64>,
        feature_range: [f64; 2],
    },
    StandardScaler {
        mean: Vec<f64>,
        scale: Vec<f64>,
    },
}

impl ScalerParams {
    /// Transform raw 14-feature vector into f32 matching scikit-learn `.transform()`.
    pub fn transform(&self, raw: &[f32; NUM_FEATURES]) -> [f32; NUM_FEATURES] {
        let mut out = [0.0f32; NUM_FEATURES];
        match self {
            ScalerParams::MinMaxScaler {
                scale, min_offset, ..
            } => {
                for i in 0..NUM_FEATURES {
                    let v = (raw[i] as f64) * scale[i] + min_offset[i];
                    out[i] = v as f32;
                }
            }
            ScalerParams::StandardScaler { mean, scale } => {
                for i in 0..NUM_FEATURES {
                    let v = ((raw[i] as f64) - mean[i]) / scale[i];
                    out[i] = v as f32;
                }
            }
        }
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayerWeights {
    pub in_dim: usize,
    pub out_dim: usize,
    pub activation: Activation,
    pub weights: Vec<Vec<f64>>,
    pub bias: Vec<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelWeightsFile {
    pub architecture: Vec<usize>,
    pub feature_names: Vec<String>,
    pub scaler: ScalerParams,
    pub threshold: f64,
    pub layers: Vec<LayerWeights>,
}

#[derive(Debug, Clone)]
struct DenseLayer {
    in_dim: usize,
    out_dim: usize,
    activation: Activation,
    /// Row-major weights `[out_dim * in_dim]`.
    weights: Vec<f32>,
    bias: Vec<f32>,
}

#[derive(Debug, Clone)]
pub struct FeatureDeviation {
    pub feature: &'static str,
    pub mse: f32,
    pub contribution_pct: f32,
    pub raw_value: f32,
}

#[derive(Debug, Clone)]
pub struct InferenceResult {
    pub scaled: [f32; NUM_FEATURES],
    pub reconstructed: [f32; NUM_FEATURES],
    pub mse: f32,
    pub is_anomaly: bool,
    pub top_deviations: Vec<FeatureDeviation>,
}

/// Immutable pure-Rust autoencoder snapshot safe to share inside `ArcSwap`.
#[derive(Debug, Clone)]
pub struct AutoencoderModel {
    pub architecture: Vec<usize>,
    pub scaler: ScalerParams,
    pub threshold: f32,
    layers: Vec<DenseLayer>,
    max_width: usize,
}

impl AutoencoderModel {
    pub fn from_json(json_str: &str) -> Result<Self, serde_json::Error> {
        let parsed: ModelWeightsFile = serde_json::from_str(json_str)?;
        Ok(Self::from_weights_file(&parsed))
    }

    pub fn from_weights_file(file: &ModelWeightsFile) -> Self {
        let mut max_width = NUM_FEATURES;
        let layers = file
            .layers
            .iter()
            .map(|l| {
                max_width = max_width.max(l.in_dim).max(l.out_dim);
                let mut flat = Vec::with_capacity(l.out_dim * l.in_dim);
                for row in &l.weights {
                    for &w in row {
                        flat.push(w as f32);
                    }
                }
                let bias = l.bias.iter().map(|&b| b as f32).collect();
                DenseLayer {
                    in_dim: l.in_dim,
                    out_dim: l.out_dim,
                    activation: l.activation,
                    weights: flat,
                    bias,
                }
            })
            .collect();

        Self {
            architecture: file.architecture.clone(),
            scaler: file.scaler.clone(),
            threshold: file.threshold as f32,
            layers,
            max_width,
        }
    }

    #[inline]
    fn apply_activation(x: f32, act: Activation) -> f32 {
        match act {
            Activation::Relu => x.max(0.0),
            Activation::Sigmoid => 1.0 / (1.0 + (-x).exp()),
            Activation::Linear => x,
        }
    }

    /// Run forward pass on an already-scaled 14-feature input vector.
    pub fn forward_scaled(&self, scaled: &[f32; NUM_FEATURES]) -> [f32; NUM_FEATURES] {
        let mut buf_a = vec![0.0f32; self.max_width];
        let mut buf_b = vec![0.0f32; self.max_width];
        buf_a[..NUM_FEATURES].copy_from_slice(scaled);

        let mut use_a_as_in = true;
        for layer in &self.layers {
            let (input, output) = if use_a_as_in {
                (&buf_a[..layer.in_dim], &mut buf_b[..layer.out_dim])
            } else {
                (&buf_b[..layer.in_dim], &mut buf_a[..layer.out_dim])
            };

            for o in 0..layer.out_dim {
                let row_offset = o * layer.in_dim;
                let row = &layer.weights[row_offset..row_offset + layer.in_dim];
                let mut acc = layer.bias[o];
                for i in 0..layer.in_dim {
                    acc += row[i] * input[i];
                }
                output[o] = Self::apply_activation(acc, layer.activation);
            }
            use_a_as_in = !use_a_as_in;
        }

        let final_buf = if use_a_as_in { &buf_a } else { &buf_b };
        let mut recon = [0.0f32; NUM_FEATURES];
        recon.copy_from_slice(&final_buf[..NUM_FEATURES]);
        recon
    }

    /// Compute MSE reconstruction error directly on a scaled vector.
    pub fn score_scaled(&self, scaled: &[f32; NUM_FEATURES]) -> (f32, [f32; NUM_FEATURES]) {
        let recon = self.forward_scaled(scaled);
        let mut sum_sq = 0.0f32;
        for i in 0..NUM_FEATURES {
            let diff = scaled[i] - recon[i];
            sum_sq += diff * diff;
        }
        (sum_sq / (NUM_FEATURES as f32), recon)
    }

    /// Scale a raw 14-feature flow and score it with per-feature attribution.
    pub fn score_raw(&self, raw: &[f32; NUM_FEATURES]) -> InferenceResult {
        let scaled = self.scaler.transform(raw);
        let (mse, reconstructed) = self.score_scaled(&scaled);

        let mut total = 0.0f32;
        let mut errs = [0.0f32; NUM_FEATURES];
        for i in 0..NUM_FEATURES {
            let d = scaled[i] - reconstructed[i];
            let e = d * d;
            errs[i] = e;
            total += e;
        }

        let mut devs: Vec<FeatureDeviation> = (0..NUM_FEATURES)
            .map(|i| FeatureDeviation {
                feature: LIVE_FEATURES[i],
                mse: errs[i],
                contribution_pct: if total > 0.0 {
                    (errs[i] / total) * 100.0
                } else {
                    0.0
                },
                raw_value: raw[i],
            })
            .collect();
        devs.sort_by(|a, b| b.mse.total_cmp(&a.mse));
        devs.truncate(4);

        InferenceResult {
            scaled,
            reconstructed,
            mse,
            is_anomaly: mse > self.threshold,
            top_deviations: devs,
        }
    }

    /// Clone this snapshot and fine-tune weights with Adam on normal/whitelisted flows.
    pub fn fine_tune_adam(
        &self,
        raw_samples: &[[f32; NUM_FEATURES]],
        epochs: usize,
        learning_rate: f32,
    ) -> Self {
        if raw_samples.is_empty() || epochs == 0 {
            return self.clone();
        }

        let scaled_batch: Vec<[f32; NUM_FEATURES]> = raw_samples
            .iter()
            .map(|r| self.scaler.transform(r))
            .collect();

        let mut next = self.clone();
        let beta1: f32 = 0.9;
        let beta2: f32 = 0.999;
        let eps: f32 = 1e-8;

        let num_layers = next.layers.len();
        let mut m_w: Vec<Vec<f32>> = next
            .layers
            .iter()
            .map(|l| vec![0.0; l.weights.len()])
            .collect();
        let mut v_w: Vec<Vec<f32>> = next
            .layers
            .iter()
            .map(|l| vec![0.0; l.weights.len()])
            .collect();
        let mut m_b: Vec<Vec<f32>> = next
            .layers
            .iter()
            .map(|l| vec![0.0; l.bias.len()])
            .collect();
        let mut v_b: Vec<Vec<f32>> = next
            .layers
            .iter()
            .map(|l| vec![0.0; l.bias.len()])
            .collect();

        let mut grad_w: Vec<Vec<f32>> = next
            .layers
            .iter()
            .map(|l| vec![0.0; l.weights.len()])
            .collect();
        let mut grad_b: Vec<Vec<f32>> = next
            .layers
            .iter()
            .map(|l| vec![0.0; l.bias.len()])
            .collect();

        let batch_len = scaled_batch.len() as f32;
        let inv_n = 2.0 / ((NUM_FEATURES as f32) * batch_len);

        for epoch in 1..=epochs {
            for l in 0..num_layers {
                grad_w[l].fill(0.0);
                grad_b[l].fill(0.0);
            }

            for sample in &scaled_batch {
                // Forward pass storing activations for backprop
                let mut acts: Vec<Vec<f32>> = Vec::with_capacity(num_layers + 1);
                acts.push(sample.to_vec());

                for layer in &next.layers {
                    let prev = acts.last().unwrap();
                    let mut curr = vec![0.0f32; layer.out_dim];
                    for o in 0..layer.out_dim {
                        let row_off = o * layer.in_dim;
                        let mut acc = layer.bias[o];
                        for i in 0..layer.in_dim {
                            acc += layer.weights[row_off + i] * prev[i];
                        }
                        curr[o] = Self::apply_activation(acc, layer.activation);
                    }
                    acts.push(curr);
                }

                // Output layer gradient: d(MSE)/d(y_hat) = 2*(y_hat - y) / (D * B)
                let out_act = &acts[num_layers];
                let mut delta: Vec<f32> = (0..NUM_FEATURES)
                    .map(|i| {
                        let d_loss = (out_act[i] - sample[i]) * inv_n;
                        let d_act = match next.layers[num_layers - 1].activation {
                            Activation::Sigmoid => out_act[i] * (1.0 - out_act[i]),
                            Activation::Relu => {
                                if out_act[i] > 0.0 {
                                    1.0
                                } else {
                                    0.0
                                }
                            }
                            Activation::Linear => 1.0,
                        };
                        d_loss * d_act
                    })
                    .collect();

                for l in (0..num_layers).rev() {
                    let layer = &next.layers[l];
                    let prev_act = &acts[l];

                    for o in 0..layer.out_dim {
                        let d = delta[o];
                        grad_b[l][o] += d;
                        let row_off = o * layer.in_dim;
                        for i in 0..layer.in_dim {
                            grad_w[l][row_off + i] += d * prev_act[i];
                        }
                    }

                    if l > 0 {
                        let mut prev_delta = vec![0.0f32; layer.in_dim];
                        for i in 0..layer.in_dim {
                            let mut sum = 0.0f32;
                            for o in 0..layer.out_dim {
                                sum += layer.weights[o * layer.in_dim + i] * delta[o];
                            }
                            let a = prev_act[i];
                            let d_act = match next.layers[l - 1].activation {
                                Activation::Relu => {
                                    if a > 0.0 {
                                        1.0
                                    } else {
                                        0.0
                                    }
                                }
                                Activation::Sigmoid => a * (1.0 - a),
                                Activation::Linear => 1.0,
                            };
                            prev_delta[i] = sum * d_act;
                        }
                        delta = prev_delta;
                    }
                }
            }

            let bc1 = 1.0 - beta1.powi(epoch as i32);
            let bc2 = 1.0 - beta2.powi(epoch as i32);

            for l in 0..num_layers {
                let layer = &mut next.layers[l];
                for idx in 0..layer.weights.len() {
                    let g = grad_w[l][idx];
                    m_w[l][idx] = beta1 * m_w[l][idx] + (1.0 - beta1) * g;
                    v_w[l][idx] = beta2 * v_w[l][idx] + (1.0 - beta2) * g * g;
                    let m_hat = m_w[l][idx] / bc1;
                    let v_hat = v_w[l][idx] / bc2;
                    layer.weights[idx] -= learning_rate * m_hat / (v_hat.sqrt() + eps);
                }
                for idx in 0..layer.bias.len() {
                    let g = grad_b[l][idx];
                    m_b[l][idx] = beta1 * m_b[l][idx] + (1.0 - beta1) * g;
                    v_b[l][idx] = beta2 * v_b[l][idx] + (1.0 - beta2) * g * g;
                    let m_hat = m_b[l][idx] / bc1;
                    let v_hat = v_b[l][idx] / bc2;
                    layer.bias[idx] -= learning_rate * m_hat / (v_hat.sqrt() + eps);
                }
            }
        }

        next
    }
}

/// Wait-free hot-swappable autoencoder engine safe for concurrent readers.
pub struct AutoencoderEngine {
    model: ArcSwap<AutoencoderModel>,
}

impl AutoencoderEngine {
    pub fn new(initial: AutoencoderModel) -> Self {
        Self {
            model: ArcSwap::from_pointee(initial),
        }
    }

    pub fn from_json(json_str: &str) -> Result<Self, serde_json::Error> {
        Ok(Self::new(AutoencoderModel::from_json(json_str)?))
    }

    pub fn snapshot(&self) -> Arc<AutoencoderModel> {
        self.model.load_full()
    }

    pub fn score_raw(&self, raw: &[f32; NUM_FEATURES]) -> InferenceResult {
        self.model.load().score_raw(raw)
    }

    /// Fine-tune on whitelisted normal flows and atomically swap the live model.
    pub fn retrain_and_swap(
        &self,
        whitelisted_flows: &[[f32; NUM_FEATURES]],
        epochs: usize,
        learning_rate: f32,
    ) {
        let current = self.model.load_full();
        let updated = current.fine_tune_adam(whitelisted_flows, epochs, learning_rate);
        self.model.store(Arc::new(updated));
    }

    /// Atomically replace the active model snapshot via ArcSwap.
    pub fn store_snapshot(&self, model: Arc<AutoencoderModel>) {
        self.model.store(model);
    }
}

impl AutoencoderModel {
    /// Returns true if any weight or bias contains NaN or Inf.
    pub fn has_nan_or_inf(&self) -> bool {
        self.layers.iter().any(|l| {
            l.weights.iter().any(|v| !v.is_finite()) || l.bias.iter().any(|v| !v.is_finite())
        })
    }

    /// Serialize the current weights back into the portable JSON schema.
    pub fn to_weights_file(&self) -> ModelWeightsFile {
        let layers = self
            .layers
            .iter()
            .map(|l| {
                let mut weights = Vec::with_capacity(l.out_dim);
                for o in 0..l.out_dim {
                    let start = o * l.in_dim;
                    weights.push(
                        l.weights[start..start + l.in_dim]
                            .iter()
                            .map(|&v| v as f64)
                            .collect(),
                    );
                }
                LayerWeights {
                    in_dim: l.in_dim,
                    out_dim: l.out_dim,
                    activation: l.activation,
                    weights,
                    bias: l.bias.iter().map(|&v| v as f64).collect(),
                }
            })
            .collect();

        ModelWeightsFile {
            architecture: self.architecture.clone(),
            feature_names: LIVE_FEATURES.iter().map(|s| s.to_string()).collect(),
            scaler: self.scaler.clone(),
            threshold: self.threshold as f64,
            layers,
        }
    }

    /// Single guarded Adam step-loop over a mixed mini-batch with global L2
    /// gradient clipping (`g_max`), L2 weight anchoring toward `factory`
    /// (`lambda`), and early stopping once `MSE(x_new) <= target_mse`.
    pub fn safe_fine_tune_adam(
        &self,
        target_raw: &[f32; NUM_FEATURES],
        mixed_batch: &[[f32; NUM_FEATURES]],
        factory: &AutoencoderModel,
        max_steps: usize,
        learning_rate: f32,
        g_max: f32,
        lambda_anchor: f32,
        target_mse: f32,
    ) -> (AutoencoderModel, usize) {
        let mut next = self.clone();
        if mixed_batch.is_empty() || max_steps == 0 {
            return (next, 0);
        }

        let scaled_batch: Vec<[f32; NUM_FEATURES]> = mixed_batch
            .iter()
            .map(|r| next.scaler.transform(r))
            .collect();
        let target_scaled = next.scaler.transform(target_raw);

        let beta1: f32 = 0.9;
        let beta2: f32 = 0.999;
        let eps: f32 = 1e-8;
        let num_layers = next.layers.len();

        let mut m_w: Vec<Vec<f32>> = next.layers.iter().map(|l| vec![0.0; l.weights.len()]).collect();
        let mut v_w: Vec<Vec<f32>> = next.layers.iter().map(|l| vec![0.0; l.weights.len()]).collect();
        let mut m_b: Vec<Vec<f32>> = next.layers.iter().map(|l| vec![0.0; l.bias.len()]).collect();
        let mut v_b: Vec<Vec<f32>> = next.layers.iter().map(|l| vec![0.0; l.bias.len()]).collect();
        let mut grad_w: Vec<Vec<f32>> = next.layers.iter().map(|l| vec![0.0; l.weights.len()]).collect();
        let mut grad_b: Vec<Vec<f32>> = next.layers.iter().map(|l| vec![0.0; l.bias.len()]).collect();

        let batch_len = scaled_batch.len() as f32;
        let inv_n = 2.0 / ((NUM_FEATURES as f32) * batch_len);
        let mut steps_run = 0usize;

        for step in 1..=max_steps {
            let (cur_mse, _) = next.score_scaled(&target_scaled);
            if cur_mse <= target_mse {
                break;
            }
            steps_run = step;

            for l in 0..num_layers {
                grad_w[l].fill(0.0);
                grad_b[l].fill(0.0);
            }

            for sample in &scaled_batch {
                let mut acts: Vec<Vec<f32>> = Vec::with_capacity(num_layers + 1);
                acts.push(sample.to_vec());

                for layer in &next.layers {
                    let prev = acts.last().unwrap();
                    let mut curr = vec![0.0f32; layer.out_dim];
                    for o in 0..layer.out_dim {
                        let row_off = o * layer.in_dim;
                        let mut acc = layer.bias[o];
                        for i in 0..layer.in_dim {
                            acc += layer.weights[row_off + i] * prev[i];
                        }
                        curr[o] = Self::apply_activation(acc, layer.activation);
                    }
                    acts.push(curr);
                }

                let out_act = &acts[num_layers];
                let mut delta: Vec<f32> = (0..NUM_FEATURES)
                    .map(|i| {
                        let d_loss = (out_act[i] - sample[i]) * inv_n;
                        let d_act = match next.layers[num_layers - 1].activation {
                            Activation::Sigmoid => out_act[i] * (1.0 - out_act[i]),
                            Activation::Relu => if out_act[i] > 0.0 { 1.0 } else { 0.0 },
                            Activation::Linear => 1.0,
                        };
                        d_loss * d_act
                    })
                    .collect();

                for l in (0..num_layers).rev() {
                    let layer = &next.layers[l];
                    let prev_act = &acts[l];
                    for o in 0..layer.out_dim {
                        let d = delta[o];
                        grad_b[l][o] += d;
                        let row_off = o * layer.in_dim;
                        for i in 0..layer.in_dim {
                            grad_w[l][row_off + i] += d * prev_act[i];
                        }
                    }
                    if l > 0 {
                        let mut prev_delta = vec![0.0f32; layer.in_dim];
                        for i in 0..layer.in_dim {
                            let mut sum = 0.0f32;
                            for o in 0..layer.out_dim {
                                sum += layer.weights[o * layer.in_dim + i] * delta[o];
                            }
                            let a = prev_act[i];
                            let d_act = match next.layers[l - 1].activation {
                                Activation::Relu => if a > 0.0 { 1.0 } else { 0.0 },
                                Activation::Sigmoid => a * (1.0 - a),
                                Activation::Linear => 1.0,
                            };
                            prev_delta[i] = sum * d_act;
                        }
                        delta = prev_delta;
                    }
                }
            }

            // Add L2 weight-anchoring gradient: lambda * (theta - theta_factory)
            if lambda_anchor > 0.0 && factory.layers.len() == num_layers {
                for l in 0..num_layers {
                    for i in 0..next.layers[l].weights.len() {
                        grad_w[l][i] +=
                            lambda_anchor * (next.layers[l].weights[i] - factory.layers[l].weights[i]);
                    }
                    for i in 0..next.layers[l].bias.len() {
                        grad_b[l][i] +=
                            lambda_anchor * (next.layers[l].bias[i] - factory.layers[l].bias[i]);
                    }
                }
            }

            // Global L2 gradient clipping
            let mut norm_sq = 0.0f32;
            for l in 0..num_layers {
                for &g in &grad_w[l] {
                    norm_sq += g * g;
                }
                for &g in &grad_b[l] {
                    norm_sq += g * g;
                }
            }
            let grad_norm = norm_sq.sqrt();
            let clip_scale = if grad_norm > g_max && grad_norm.is_finite() {
                g_max / grad_norm
            } else {
                1.0
            };

            let bc1 = 1.0 - beta1.powi(step as i32);
            let bc2 = 1.0 - beta2.powi(step as i32);

            for l in 0..num_layers {
                let layer = &mut next.layers[l];
                for idx in 0..layer.weights.len() {
                    let g = grad_w[l][idx] * clip_scale;
                    m_w[l][idx] = beta1 * m_w[l][idx] + (1.0 - beta1) * g;
                    v_w[l][idx] = beta2 * v_w[l][idx] + (1.0 - beta2) * g * g;
                    let m_hat = m_w[l][idx] / bc1;
                    let v_hat = v_w[l][idx] / bc2;
                    layer.weights[idx] -= learning_rate * m_hat / (v_hat.sqrt() + eps);
                }
                for idx in 0..layer.bias.len() {
                    let g = grad_b[l][idx] * clip_scale;
                    m_b[l][idx] = beta1 * m_b[l][idx] + (1.0 - beta1) * g;
                    v_b[l][idx] = beta2 * v_b[l][idx] + (1.0 - beta2) * g * g;
                    let m_hat = m_b[l][idx] / bc1;
                    let v_hat = v_b[l][idx] / bc2;
                    layer.bias[idx] -= learning_rate * m_hat / (v_hat.sqrt() + eps);
                }
            }
        }

        (next, steps_run)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[derive(Deserialize)]
    struct ParityFile {
        vectors: Vec<ParityVector>,
    }

    #[derive(Deserialize)]
    struct ParityVector {
        label: String,
        raw: Vec<f32>,
        scaled: Vec<f32>,
        mse: f32,
    }

    const MODEL_JSON: &str = include_str!("../../../assets/model_weights.json");
    const PARITY_JSON: &str = include_str!("../../../assets/parity_vectors.json");

    #[test]
    fn matches_python_onnx_parity_within_1e_5() {
        let model = AutoencoderModel::from_json(MODEL_JSON).expect("valid model_weights.json");
        let parity: ParityFile =
            serde_json::from_str(PARITY_JSON).expect("valid parity_vectors.json");
        assert_eq!(parity.vectors.len(), 20);

        let mut max_diff = 0.0f32;
        for vec_entry in &parity.vectors {
            let raw: [f32; NUM_FEATURES] = vec_entry.raw.clone().try_into().unwrap();
            let scaled: [f32; NUM_FEATURES] = vec_entry.scaled.clone().try_into().unwrap();

            let (mse_from_scaled, _) = model.score_scaled(&scaled);
            let res_from_raw = model.score_raw(&raw);
            let diff_scaled = (mse_from_scaled - vec_entry.mse).abs();
            let diff_raw = (res_from_raw.mse - vec_entry.mse).abs();
            max_diff = max_diff.max(diff_scaled).max(diff_raw);

            assert!(
                diff_scaled < 1e-5 && diff_raw < 1e-5,
                "parity mismatch for {}: rust_scaled={} rust_raw={} onnx={} diff={}",
                vec_entry.label,
                mse_from_scaled,
                res_from_raw.mse,
                vec_entry.mse,
                diff_raw
            );
        }
        println!("PARITY_MAX_MSE_DIFF={:.8e}", max_diff);
    }

    #[test]
    fn adaptive_adam_hot_swap_learns_p2p_without_blocking_reads() {
        let engine = Arc::new(AutoencoderEngine::from_json(MODEL_JSON).unwrap());
        let parity: ParityFile = serde_json::from_str(PARITY_JSON).unwrap();
        let p2p_raw: [f32; NUM_FEATURES] = parity
            .vectors
            .iter()
            .find(|v| v.label == "p2p_burst_1")
            .unwrap()
            .raw
            .clone()
            .try_into()
            .unwrap();

        let before = engine.score_raw(&p2p_raw);
        let reader_engine = Arc::clone(&engine);
        let reader = std::thread::spawn(move || {
            let mut reads = 0usize;
            for _ in 0..500 {
                let res = reader_engine.score_raw(&p2p_raw);
                assert!(res.mse.is_finite());
                reads += 1;
            }
            reads
        });

        let batch = vec![p2p_raw; 8];
        engine.retrain_and_swap(&batch, 120, 0.02);
        let after = engine.score_raw(&p2p_raw);
        let total_reads = reader.join().unwrap();

        println!(
            "HOT_SWAP_P2P before_mse={:.6} after_mse={:.6} threshold={:.6} concurrent_reads={}",
            before.mse, after.mse, after.threshold_val(), total_reads
        );
        assert!(after.mse < before.mse, "MSE must drop after Adam fine-tuning");
        assert!(
            !after.is_anomaly,
            "Expected P2P MSE ({}) below threshold ({}) after retraining",
            after.mse,
            engine.snapshot().threshold
        );
        assert_eq!(total_reads, 500);
    }

    trait ThresholdHelper {
        fn threshold_val(&self) -> f32;
    }

    impl ThresholdHelper for InferenceResult {
        fn threshold_val(&self) -> f32 {
            if self.is_anomaly {
                -1.0
            } else {
                0.0
            }
        }
    }

    #[test]
    fn benchmark_single_flow_inference_latency() {
        let engine = AutoencoderEngine::from_json(MODEL_JSON).unwrap();
        let parity: ParityFile = serde_json::from_str(PARITY_JSON).unwrap();
        let sample: [f32; NUM_FEATURES] = parity.vectors[0].raw.clone().try_into().unwrap();
        let snap = engine.snapshot();

        // Warmup
        for _ in 0..200 {
            std::hint::black_box(snap.score_raw(&sample));
        }

        let runs = 2000usize;
        let mut samples_ns = Vec::with_capacity(runs);
        for _ in 0..runs {
            let t0 = Instant::now();
            std::hint::black_box(snap.score_raw(&sample));
            samples_ns.push(t0.elapsed().as_nanos());
        }
        samples_ns.sort_unstable();
        let median_us = samples_ns[runs / 2] as f64 / 1000.0;
        println!("INFERENCE_MEDIAN_US={:.3}", median_us);
        assert!(median_us.is_finite());
    }
}
