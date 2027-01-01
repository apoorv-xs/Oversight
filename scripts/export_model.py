"""Read-only exporter for OVERSIGHT v1 ONNX/PyTorch autoencoder + MinMaxScaler.

Reads strictly from B:\\archive\\oneoffs\\MJPR\\Oversight\\model\\ without
modifying any file in the legacy repository, and writes:
  - B:\\oversight-rs\\assets\\model_weights.json
  - B:\\oversight-rs\\assets\\parity_vectors.json
"""

from __future__ import annotations

import json
from pathlib import Path
import joblib
import numpy as np
import onnxruntime as ort
import torch

OLD_MODEL_DIR = Path(r"B:\archive\oneoffs\MJPR\Oversight\model")
OUT_DIR = Path(r"B:\oversight-rs\assets")

LIVE_FEATURES = [
    "dur",
    "spkts",
    "dpkts",
    "sbytes",
    "dbytes",
    "rate",
    "sttl",
    "dttl",
    "sload",
    "dload",
    "swin",
    "dwin",
    "smean",
    "dmean",
]


def build_parity_raw_vectors() -> list[tuple[str, list[float]]]:
    """20 deterministic raw 14-feature flow vectors across 5 traffic classes."""
    return [
        # Normal HTTPS / web flows (5)
        ("normal_https_1", [1.20, 12, 10, 1800, 9400, 18.33, 64, 57, 12000.0, 62666.67, 255, 255, 150.0, 940.0]),
        ("normal_https_2", [2.45, 24, 22, 3600, 28500, 18.78, 64, 58, 11755.10, 93061.22, 255, 255, 150.0, 1295.45]),
        ("normal_https_3", [0.85, 8, 7, 1240, 4800, 17.65, 128, 56, 11670.59, 45176.47, 8192, 255, 155.0, 685.71]),
        ("normal_dns_1", [0.04, 1, 1, 78, 142, 50.0, 64, 57, 15600.0, 28400.0, 0, 0, 78.0, 142.0]),
        ("normal_dns_2", [0.06, 2, 2, 152, 280, 66.67, 128, 59, 20266.67, 37333.33, 0, 0, 76.0, 140.0]),
        # High-rate SYN scan (4)
        ("syn_scan_1", [0.001, 1, 0, 60, 0, 1000.0, 64, 0, 480000.0, 0.0, 1024, 0, 60.0, 0.0]),
        ("syn_scan_2", [0.002, 2, 0, 120, 0, 1000.0, 42, 0, 480000.0, 0.0, 1024, 0, 60.0, 0.0]),
        ("syn_scan_3", [0.001, 5, 0, 270, 0, 5000.0, 54, 0, 2160000.0, 0.0, 2048, 0, 54.0, 0.0]),
        ("syn_scan_4", [0.005, 12, 1, 648, 54, 2600.0, 64, 64, 1036800.0, 86400.0, 1024, 0, 54.0, 54.0]),
        # ICMP flood (4)
        ("icmp_flood_1", [0.01, 150, 0, 14700, 0, 15000.0, 255, 0, 11760000.0, 0.0, 0, 0, 98.0, 0.0]),
        ("icmp_flood_2", [0.02, 300, 0, 29400, 0, 15000.0, 254, 0, 11760000.0, 0.0, 0, 0, 98.0, 0.0]),
        ("icmp_flood_3", [0.05, 500, 10, 50000, 840, 10200.0, 255, 64, 8000000.0, 134400.0, 0, 0, 100.0, 84.0]),
        ("icmp_flood_4", [0.001, 80, 0, 81920, 0, 80000.0, 255, 0, 655360000.0, 0.0, 0, 0, 1024.0, 0.0]),
        # Port sweep (3)
        ("port_sweep_1", [0.003, 3, 1, 162, 54, 1333.33, 64, 64, 432000.0, 144000.0, 1024, 0, 54.0, 54.0]),
        ("port_sweep_2", [0.008, 6, 0, 324, 0, 750.0, 48, 0, 324000.0, 0.0, 512, 0, 54.0, 0.0]),
        ("port_sweep_3", [0.015, 20, 2, 1080, 108, 1466.67, 62, 64, 576000.0, 57600.0, 1024, 0, 54.0, 54.0]),
        # P2P / sync burst (4)
        ("p2p_burst_1", [4.80, 640, 590, 896000, 812000, 256.25, 64, 62, 1493333.33, 1353333.33, 65535, 65535, 1400.0, 1376.27]),
        ("p2p_burst_2", [3.20, 420, 410, 588000, 574000, 259.38, 128, 61, 1470000.0, 1435000.0, 65535, 64240, 1400.0, 1400.0]),
        ("p2p_burst_3", [5.00, 900, 880, 1260000, 1232000, 356.0, 64, 59, 2016000.0, 1971200.0, 65535, 65535, 1400.0, 1400.0]),
        ("p2p_burst_4", [1.90, 210, 185, 273000, 240500, 207.89, 128, 128, 1149473.68, 1012631.58, 65535, 65535, 1300.0, 1300.0]),
    ]


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    scaler_path = OLD_MODEL_DIR / "scaler.pkl"
    pth_path = OLD_MODEL_DIR / "autoencoder.pth"
    onnx_path = OLD_MODEL_DIR / "autoencoder.onnx"
    threshold_path = OLD_MODEL_DIR / "threshold.json"

    scaler = joblib.load(scaler_path)
    threshold = float(json.loads(threshold_path.read_text(encoding="utf-8"))["threshold"])
    state = torch.load(pth_path, map_location="cpu", weights_only=True)

    # Extract exact layer order from NetworkAutoencoder (14 -> 8 -> 4 -> 8 -> 14)
    layer_keys = [
        ("encoder.0", "relu"),
        ("encoder.2", "relu"),
        ("decoder.0", "relu"),
        ("decoder.2", "sigmoid"),
    ]
    layers = []
    dims = []
    for idx, (prefix, activation) in enumerate(layer_keys):
        w = state[f"{prefix}.weight"].detach().cpu().numpy().astype(np.float64)
        b = state[f"{prefix}.bias"].detach().cpu().numpy().astype(np.float64)
        if idx == 0:
            dims.append(int(w.shape[1]))
        dims.append(int(w.shape[0]))
        layers.append(
            {
                "in_dim": int(w.shape[1]),
                "out_dim": int(w.shape[0]),
                "activation": activation,
                "weights": w.tolist(),
                "bias": b.tolist(),
            }
        )

    # Handle MinMaxScaler or StandardScaler metadata explicitly
    scaler_type = type(scaler).__name__
    if scaler_type == "MinMaxScaler":
        scaler_info = {
            "type": "MinMaxScaler",
            "data_min": scaler.data_min_.astype(np.float64).tolist(),
            "data_max": scaler.data_max_.astype(np.float64).tolist(),
            "scale": scaler.scale_.astype(np.float64).tolist(),
            "min_offset": scaler.min_.astype(np.float64).tolist(),
            "feature_range": [float(scaler.feature_range[0]), float(scaler.feature_range[1])],
        }
    elif scaler_type == "StandardScaler":
        scaler_info = {
            "type": "StandardScaler",
            "mean": scaler.mean_.astype(np.float64).tolist(),
            "scale": scaler.scale_.astype(np.float64).tolist(),
        }
    else:
        raise ValueError(f"Unsupported scaler type: {scaler_type}")

    model_weights = {
        "architecture": dims,
        "feature_names": LIVE_FEATURES,
        "scaler": scaler_info,
        "threshold": threshold,
        "layers": layers,
    }
    (OUT_DIR / "model_weights.json").write_text(json.dumps(model_weights, indent=2), encoding="utf-8")

    # Compute exact ONNX Runtime MSE reconstruction errors for all 20 parity vectors
    session = ort.InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"])
    input_name = session.get_inputs()[0].name

    raw_samples = build_parity_raw_vectors()
    raw_mat = np.array([row for _, row in raw_samples], dtype=np.float64)
    scaled_mat = scaler.transform(raw_mat).astype(np.float32)
    recon_mat = session.run(None, {input_name: scaled_mat})[0].astype(np.float32)
    mse_vec = np.mean((scaled_mat - recon_mat) ** 2, axis=1)

    parity = {
        "feature_names": LIVE_FEATURES,
        "threshold": threshold,
        "vectors": [
            {
                "label": label,
                "raw": raw,
                "scaled": [float(x) for x in scaled_mat[i].tolist()],
                "reconstructed": [float(x) for x in recon_mat[i].tolist()],
                "mse": float(mse_vec[i]),
            }
            for i, (label, raw) in enumerate(raw_samples)
        ],
    }
    (OUT_DIR / "parity_vectors.json").write_text(json.dumps(parity, indent=2), encoding="utf-8")

    print(f"Exported architecture={'-'.join(map(str, dims))}, scaler={scaler_type}, threshold={threshold:.8f}")
    print(f"Parity vectors={len(raw_samples)}, mse_min={float(mse_vec.min()):.6f}, mse_max={float(mse_vec.max()):.6f}")


if __name__ == "__main__":
    main()
