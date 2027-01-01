# Security Policy

## Scope
OVERSIGHT v2 is a defensive local Windows 11 network anomaly and malware-trace monitor. It analyzes local flow metadata (packet counts, bytes, timing, ports, TTL, TCP windows) using an embedded pure-Rust autoencoder and local FireHOL prefix rules.

It does **not** decrypt or inspect TLS payloads, inspect DNS query strings, or perform offensive scanning or exploitation.

## Reporting a Vulnerability
Please report security issues privately through GitHub Security Advisories or by contacting the maintainer directly before opening a public issue. Include:
- Affected version or commit SHA
- Reproduction steps
- Impact assessment

## Security Design Highlights
- **Least-Privilege Execution:** `oversight-tauri.exe` embeds an `asInvoker` manifest and never runs the WebView2 UI elevated.
- **On-Demand Elevation:** Elevated firewall actions use `--fw-helper` via Windows `ShellExecuteW("runas")` only when explicitly triggered.
- **Anti-Lockout Guard:** Rejects loopback, link-local, RFC1918 private, CGNAT/Tailscale (`100.64.0.0/10`), and reserved addresses before applying any block rule.
- **Strict Offline CSP:** Zero external network requests, strict `connect-src ipc: http://ipc.localhost`, and `'wasm-unsafe-eval'` only for the embedded pure-Rust WASM module.
- **Single-Instance Enforcement:** Prevents duplicate monitor instances via `tauri-plugin-single-instance`.
- **Safe DLL Probing:** Resolves `%SystemRoot%\System32\Npcap\wpcap.dll` explicitly with `LOAD_LIBRARY_SEARCH_SYSTEM32` to mitigate DLL search-order hijacking.
- **Atomic Persistence:** Writes state via temp file, `sync_all()`, `.bak` backup, and `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` with retry.
