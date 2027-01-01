# OVERSIGHT v2

Defensive local Windows 11 network anomaly and malware-trace monitor with an embedded pure-Rust autoencoder and live WASM demo.

[Live Interactive WASM Demo](https://oversight-rs.vercel.app)

![OVERSIGHT v2 Normal Baseline](docs/media/qa_01_normal.png)

![OVERSIGHT v2 Critical Threat State](docs/media/qa_03_critical.png)

## Benchmarks (Python v1 vs Rust v2)

| Metric | Result |
| --- | --- |
| Binary size (native Windows x64) | **3.79 MB** native `.exe` |
| Background tray RAM (WebView2 destroyed on hide) | **30.00 MB** |
| Active HUD RAM (Rust host + WebView2) | **134.40 MB** |
| Autoencoder inference latency | **5.30 us** per flow (pure-Rust `14-8-4-8-14` MLP, max MSE diff `2.98e-8` vs PyTorch/ONNX) |
| Live online retraining | Guarded replay-reservoir Adam optimizer + `ArcSwap` lock-free hot-swap (50x stable, zero NaN/Inf) |
| Browser demo payload | **82.42 KB** gzipped WASM, **0** external network requests |

## Features
- **Pure-Rust Anomaly Engine (`crates/oversight-core`):** Symmetric `14-8-4-8-14` MLP autoencoder, `MinMaxScaler`, FireHOL `.netset` Stage 1 prefix lookup, zero-allocation `etherparse` flow aggregation, per-feature MSE attribution (`top_drivers`), experience replay reservoir (`N=512` + 64-flow immutable seed), L2 weight anchoring, holdout gate (`<=5%` degradation), 5-slot snapshot undo ring, deterministic allowlist, and 5-minute alert deduplication.
- **Native Windows 11 Desktop (`crates/oversight-tauri`):** Runtime `/DELAYLOAD:wpcap.dll` + explicit `%SystemRoot%\System32\Npcap\wpcap.dll` probe, native IP Helper process-to-port attribution, **Local Host Security Posture** check (Windows Defender Firewall profile status, UAC state, local listening service inventory), anti-lockout guard + on-demand `--fw-helper` elevation via `ShellExecuteW("runas")`, atomic `%APPDATA%` persistence with `.bak` fallback, strict offline CSP, single-instance enforcement, and true low-RAM tray mode.
- **Daily-Driver UI (`ui/`):** Searchable Connections & Alerts table (capped 500-row ring buffer, filter chips, sortable columns, inline `top_drivers`, CSV/JSON export), Allowlist manager, Undo Retrain / Reset Model controls, Emergency Unblock All (desktop), offline `world-atlas` 3D tactical globe with 2D SVG WebGL fallback + GPU idle throttling (`2D Eco Mode`), and 5 scenario-reactive themes.
- **Browser WASM Demo (`crates/oversight-wasm`):** Runs the exact same Rust engine directly in the browser with `DEMO: SIMULATED TRAFFIC` badge and muted-by-default opt-in audio.

## Scope & Known Blind Spots

| Area | Status |
| --- | --- |
| Local flow metadata (duration, packets, bytes, rate, TTL, TCP windows) | Analyzed |
| Known malicious prefix matching (embedded FireHOL sample) | Analyzed |
| Local Host Security Posture (Firewall profiles, UAC, listening service inventory) | Analyzed |
| Encrypted TLS payloads (e.g., C2 jitter inside HTTPS) | Not inspected |
| DNS query strings (e.g., DNS tunneling inside TXT/subdomain labels) | Not inspected |

## Quickstart

### Build Browser WASM Demo
```powershell
cargo build --target wasm32-unknown-unknown --release -p oversight-wasm
wasm-bindgen --target web --out-dir ui/src/wasm target/wasm32-unknown-unknown/release/oversight_wasm.wasm
cd ui
npm install
npm run build
npx vite preview
```

### Build Native Windows Desktop App
```powershell
cd ui && npm run build && cd ..
cargo build --release -p oversight-tauri
```

### Verify Tests
```powershell
cargo test --workspace
```

## Responsible Use & Signing
OVERSIGHT v2 is strictly a defensive local monitoring and host posture tool. Active firewall blocking requires explicit Administrator elevation and applies grouped temporary `OVERSIGHT_BLOCK_<IP>` rules via standard Windows Defender Firewall COM APIs. See [SECURITY.md](SECURITY.md) and [CODE_SIGNING.md](CODE_SIGNING.md).

## License
MIT License. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
