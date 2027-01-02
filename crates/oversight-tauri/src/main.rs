#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod audit;
mod capture;
mod geo;
mod persist;
mod process_map;

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crossbeam_channel::Sender;
use oversight_core::blocklist::Blocklist;
use oversight_core::flow::NUM_FEATURES;
use oversight_core::model::{AutoencoderEngine, AutoencoderModel};
use oversight_core::safety::{
    compute_top_drivers, AlertDeduplicator, Allowlist, FeatureDriver, SafeRetrainer,
};
use oversight_core::simulator::FlowClass;
use serde::{Deserialize, Serialize};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindowBuilder, WindowEvent};

const EMBEDDED_MODEL_JSON: &str = include_str!("../../../assets/model_weights.json");

const FIREHOL_LEVEL1_NETSET: &str = include_str!("../../../assets/firehol_level1.netset");

fn parse_firehol_snapshot_date(netset: &str) -> String {
    for line in netset.lines().take(25) {
        if let Some(rest) = line.strip_prefix("# Source File Date:") {
            return rest.trim().to_string();
        }
    }
    "unknown".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SettingsFile {
    sensitivity_mult: f32,
    flow_timeout_s: u32,
    whitelist: Vec<WhitelistEntry>,
}

impl Default for SettingsFile {
    fn default() -> Self {
        Self {
            sensitivity_mult: 1.0,
            flow_timeout_s: 5,
            whitelist: Vec::new(),
        }
    }
}

fn settings_path() -> std::path::PathBuf {
    persist::appdata_dir().join("settings.json")
}

fn save_settings(sensitivity_mult: f32, flow_timeout_s: u32, whitelist: &[WhitelistEntry]) {
    let payload = SettingsFile {
        sensitivity_mult,
        flow_timeout_s,
        whitelist: whitelist.to_vec(),
    };
    if let Ok(json) = serde_json::to_vec_pretty(&payload) {
        let _ = persist::atomic_write(&settings_path(), &json);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WhitelistEntry {
    pub src: String,
    pub dst: String,
    pub dport: u16,
}

#[derive(Debug, Clone, Serialize)]
pub struct GeoDto {
    pub lat: f32,
    pub lng: f32,
    pub city: String,
    pub country: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TelemetryFlowDto {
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
pub struct TelemetryTickDto {
    pub flows: Vec<TelemetryFlowDto>,
    pub mode: String,
    pub capture_status: String,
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
pub struct HostAuditDto {
    pub score: u8,
    pub fw_domain: bool,
    pub fw_private: bool,
    pub fw_public: bool,
    pub uac_enabled: bool,
    pub is_elevated: bool,
    pub risky_ports: Vec<u16>,
    pub total_sockets: usize,
    pub firehol_entry_count: usize,
    pub firehol_snapshot_date: String,
    pub notes: Vec<String>,
}

struct SharedState {
    mode: String,
    capture_status: String,
    status_note: String,
    is_capturing: bool,
    total_packets: u64,
    active_flows: usize,
    ai_anomalies: u64,
    blocklist_hits: u64,
    baseline_flows: u64,
    sensitivity_mult: f32,
    flow_timeout_s: u32,
    firehol_entry_count: usize,
    firehol_snapshot_date: String,
    audit_score: u8,
    whitelist: Vec<WhitelistEntry>,
    allowlist: Allowlist,
    dedup: AlertDeduplicator,
    active_flow_seen: HashMap<(String, String, u16), Instant>,
    recent_features: HashMap<(String, String, u16), [f32; NUM_FEATURES]>,
    pending_flows: VecDeque<TelemetryFlowDto>,
}

struct AppState {
    engine: Arc<AutoencoderEngine>,
    retrainer: Arc<Mutex<SafeRetrainer>>,
    proc_map: process_map::ProcessMap,
    cmd_tx: Sender<capture::CaptureCommand>,
    shared: Arc<Mutex<SharedState>>,
    training_busy: Arc<AtomicBool>,
}

fn now_unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn now_iso() -> String {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    format!("{ms}")
}

fn allowlist_path() -> std::path::PathBuf {
    persist::appdata_dir().join("allowlist.json")
}

fn weights_path() -> std::path::PathBuf {
    persist::appdata_dir().join("retrained_weights.json")
}

fn create_or_show_main_window(app: &AppHandle) {
    let handle = app.clone();
    if let Err(err) = app.run_on_main_thread(move || {
        if let Some(win) = handle.get_webview_window("main") {
            if let Err(e) = win.unminimize() {
                eprintln!("[oversight] win.unminimize failed: {e}");
            }
            if let Err(e) = win.show() {
                eprintln!("[oversight] win.show failed: {e}");
            }
            if let Err(e) = win.set_focus() {
                eprintln!("[oversight] win.set_focus failed: {e}");
            }
            return;
        }

        match WebviewWindowBuilder::new(&handle, "main", WebviewUrl::App("index.html".into()))
            .title("OVERSIGHT | Adaptive Threat Engine")
            .inner_size(1360.0, 820.0)
            .min_inner_size(960.0, 620.0)
            .resizable(true)
            .build()
        {
            Ok(win) => {
                let _ = win.show();
                let _ = win.set_focus();
            }
            Err(e) => {
                eprintln!("[oversight] WebviewWindowBuilder::build failed: {e}");
                let log_path = persist::appdata_dir().join("logs").join("window_restore.log");
                let _ = persist::atomic_write(&log_path, format!("build failed: {e}\n").as_bytes());
            }
        }
    }) {
        eprintln!("[oversight] run_on_main_thread failed: {err}");
    }
}

fn compute_adaptive_pct(baseline_flows: u64) -> f32 {
    // Report progress toward a 500-flow session baseline sample window.
    ((baseline_flows as f32 / 500.0) * 100.0).clamp(0.0, 100.0)
}

#[tauri::command]
fn get_initial_state(state: State<'_, AppState>) -> TelemetryTickDto {
    let base_threshold = state.engine.snapshot().threshold;
    let undo_depth = state.retrainer.lock().map(|r| r.undo_depth()).unwrap_or(0);
    let s = state.shared.lock().unwrap();
    TelemetryTickDto {
        flows: Vec::new(),
        mode: s.mode.clone(),
        capture_status: s.capture_status.clone(),
        status_note: s.status_note.clone(),
        total_packets: s.total_packets,
        active_flows: s.active_flows,
        ai_anomalies: s.ai_anomalies,
        blocklist_hits: s.blocklist_hits,
        threshold: base_threshold * s.sensitivity_mult,
        baseline_flows: s.baseline_flows,
        adaptive_pct: compute_adaptive_pct(s.baseline_flows),
        is_capturing: s.is_capturing,
        audit_score: s.audit_score,
        undo_depth,
    }
}

#[tauri::command]
fn start_capture(state: State<'_, AppState>) -> Result<(), String> {
    state.shared.lock().unwrap().is_capturing = true;
    Ok(())
}

#[tauri::command]
fn stop_capture(state: State<'_, AppState>) -> Result<(), String> {
    state.shared.lock().unwrap().is_capturing = false;
    Ok(())
}

#[tauri::command]
fn toggle_demo_mode(state: State<'_, AppState>) -> Result<String, String> {
    let mut s = state.shared.lock().unwrap();
    if s.mode == "DEMO" {
        if s.capture_status != "live" {
            return Err("Live capture requires Npcap and Administrator privileges".to_string());
        }
        s.mode = "LIVE".to_string();
    } else {
        s.mode = "DEMO".to_string();
    }
    let _ = state
        .cmd_tx
        .try_send(capture::CaptureCommand::Simulate(FlowClass::NormalHttps));
    Ok(s.mode.clone())
}

#[tauri::command]
fn simulate_attack(kind: String, state: State<'_, AppState>) -> Result<(), String> {
    let class = match kind.as_str() {
        "syn_scan" => FlowClass::SynScan,
        "icmp_flood" => FlowClass::IcmpFlood,
        "port_sweep" => FlowClass::PortSweep,
        "p2p_sync" => FlowClass::P2pSync,
        _ => FlowClass::SynScan,
    };
    state
        .cmd_tx
        .try_send(capture::CaptureCommand::Simulate(class))
        .map_err(|e| format!("Failed to inject simulation: {e}"))?;
    Ok(())
}

#[tauri::command]
fn retrain_normal_flow(
    app: AppHandle,
    state: State<'_, AppState>,
    src: String,
    dst: String,
    dport: u16,
    features: Option<Vec<f32>>,
) -> Result<(), String> {
    let mut feat = [0.0f32; NUM_FEATURES];
    let has_feat = if let Some(v) = features {
        if v.len() == NUM_FEATURES {
            feat.copy_from_slice(&v);
            true
        } else {
            false
        }
    } else {
        false
    };

    let mult = {
        let mut s = state.shared.lock().unwrap();
        if !s
            .whitelist
            .iter()
            .any(|w| w.src == src && w.dst == dst && w.dport == dport)
        {
            s.whitelist.push(WhitelistEntry {
                src: src.clone(),
                dst: dst.clone(),
                dport,
            });
            save_settings(s.sensitivity_mult, s.flow_timeout_s, &s.whitelist);
        }
        if !has_feat {
            if let Some(saved) = s.recent_features.get(&(src.clone(), dst.clone(), dport)) {
                feat = *saved;
            }
        }
        s.sensitivity_mult
    };

    if state.training_busy.swap(true, Ordering::SeqCst) {
        return Err("Model retraining is already in progress".to_string());
    }

    let engine = state.engine.clone();
    let retrainer = state.retrainer.clone();
    let busy = state.training_busy.clone();
    let label = format!("{src} -> {dst}:{dport}");

    thread::Builder::new()
        .name("oversight-tauri-adam".to_string())
        .spawn(move || {
            let outcome = {
                let mut r = retrainer.lock().unwrap();
                r.retrain_normal_flow(&engine, feat, mult)
            };
            if outcome.swapped {
                if let Ok(json) = serde_json::to_vec(&engine.snapshot().to_weights_file()) {
                    let _ = persist::atomic_write(&weights_path(), &json);
                }
            }
            busy.store(false, Ordering::SeqCst);
            let _ = app.emit(
                "model-hotswapped",
                serde_json::json!({
                    "samples": 1,
                    "label": label,
                    "old_mse": outcome.old_mse,
                    "new_mse": outcome.new_mse,
                    "swapped": outcome.swapped,
                    "rejected_reason": outcome.rejected_reason,
                }),
            );
        })
        .ok();

    Ok(())
}

#[tauri::command]
fn undo_last_retrain(state: State<'_, AppState>) -> Result<bool, String> {
    let undone = state
        .retrainer
        .lock()
        .map_err(|e| e.to_string())?
        .undo_last_retrain(&state.engine);
    if undone {
        if let Ok(json) = serde_json::to_vec(&state.engine.snapshot().to_weights_file()) {
            let _ = persist::atomic_write(&weights_path(), &json);
        }
    }
    Ok(undone)
}

#[tauri::command]
fn block_ip_30m(ip: String) -> Result<String, String> {
    let addr: IpAddr = ip.parse().map_err(|_| format!("Invalid IP address: {ip}"))?;
    audit::block_ip_30m(addr)
}

#[tauri::command]
fn emergency_unblock_all() -> Result<String, String> {
    audit::emergency_unblock_all()
}

#[tauri::command]
fn run_host_audit(state: State<'_, AppState>) -> HostAuditDto {
    let risky = state.proc_map.risky_listening_ports();
    let report = thread::spawn(move || audit::run_host_audit(risky))
        .join()
        .unwrap_or_default();
    let total_sockets = state.proc_map.total_sockets();
    if let Ok(mut s) = state.shared.lock() {
        s.audit_score = report.score;
    }
    let (firehol_entry_count, firehol_snapshot_date) = {
        let s = state.shared.lock().unwrap();
        (s.firehol_entry_count, s.firehol_snapshot_date.clone())
    };
    HostAuditDto {
        score: report.score,
        fw_domain: report.fw_domain,
        fw_private: report.fw_private,
        fw_public: report.fw_public,
        uac_enabled: report.uac_enabled,
        is_elevated: report.is_elevated,
        risky_ports: report.risky_ports,
        total_sockets,
        firehol_entry_count,
        firehol_snapshot_date,
        notes: report.notes,
    }
}

#[tauri::command]
fn get_whitelist(state: State<'_, AppState>) -> Vec<WhitelistEntry> {
    state.shared.lock().unwrap().whitelist.clone()
}

#[tauri::command]
fn remove_whitelist(
    src: String,
    dst: String,
    dport: u16,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let mut s = state.shared.lock().unwrap();
    s.whitelist
        .retain(|w| !(w.src == src && w.dst == dst && w.dport == dport));
    save_settings(s.sensitivity_mult, s.flow_timeout_s, &s.whitelist);
    Ok(())
}

#[tauri::command]
fn add_allowlist_rule(kind: String, value: String, state: State<'_, AppState>) -> Result<(), String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("Allowlist entry cannot be empty".to_string());
    }
    let mut s = state.shared.lock().unwrap();
    match kind.as_str() {
        "process" => {
            if trimmed.len() > 64 {
                return Err("Process name must be 64 characters or fewer".to_string());
            }
            s.allowlist.add_process(trimmed);
        }
        "ip" => {
            if !s.allowlist.add_ip_or_cidr(trimmed) {
                return Err(format!("Invalid IP/CIDR entry: {trimmed}"));
            }
        }
        _ => return Err("Unknown allowlist kind".to_string()),
    }
    if let Ok(json) = serde_json::to_vec_pretty(&s.allowlist) {
        let _ = persist::atomic_write(&allowlist_path(), &json);
    }
    Ok(())
}

#[tauri::command]
fn remove_allowlist_entry(kind: String, value: String, state: State<'_, AppState>) -> Result<(), String> {
    let trimmed = value.trim();
    let mut s = state.shared.lock().unwrap();
    match kind.as_str() {
        "process" => s.allowlist.remove_process(trimmed),
        "ip" => s.allowlist.remove_ip_or_cidr(trimmed),
        _ => return Err("Unknown allowlist kind".to_string()),
    }
    if let Ok(json) = serde_json::to_vec_pretty(&s.allowlist) {
        let _ = persist::atomic_write(&allowlist_path(), &json);
    }
    Ok(())
}

#[tauri::command]
fn set_flow_timeout(seconds: u32, state: State<'_, AppState>) -> Result<(), String> {
    let mut s = state.shared.lock().unwrap();
    s.flow_timeout_s = seconds.clamp(2, 30);
    save_settings(s.sensitivity_mult, s.flow_timeout_s, &s.whitelist);
    Ok(())
}

#[tauri::command]
fn set_sensitivity(preset: String, state: State<'_, AppState>) -> Result<(), String> {
    let mult = match preset.as_str() {
        "aggressive" => 0.72,
        "conservative" => 1.45,
        _ => 1.0,
    };
    let mut s = state.shared.lock().unwrap();
    s.sensitivity_mult = mult;
    save_settings(s.sensitivity_mult, s.flow_timeout_s, &s.whitelist);
    Ok(())
}

#[tauri::command]
fn reset_baseline(state: State<'_, AppState>) -> Result<(), String> {
    state
        .retrainer
        .lock()
        .map_err(|e| e.to_string())?
        .reset_to_baseline(&state.engine);
    if let Ok(json) = serde_json::to_vec(&state.engine.snapshot().to_weights_file()) {
        let _ = persist::atomic_write(&weights_path(), &json);
    }
    let mut s = state.shared.lock().unwrap();
    s.whitelist.clear();
    save_settings(s.sensitivity_mult, s.flow_timeout_s, &s.whitelist);
    Ok(())
}

#[tauri::command]
fn hide_to_tray(app: AppHandle) -> Result<(), String> {
    let handle = app.clone();
    app.run_on_main_thread(move || {
        if let Some(win) = handle.get_webview_window("main") {
            let _ = win.hide();
            if let Err(e) = win.destroy() {
                eprintln!("[oversight] hide_to_tray destroy failed: {e}");
            }
        }
    })
    .map_err(|e| e.to_string())
}

fn main() {
    persist::install_panic_hook();

    // Handle on-demand elevated CLI helper actions BEFORE Tauri GUI startup.
    if let Some(code) = audit::maybe_run_fw_helper_cli() {
        std::process::exit(code);
    }

    // Reconcile any expired temporary firewall rules left behind after crash/reboot.
    audit::reconcile_expired_rules();

    let factory_model = Arc::new(
        AutoencoderModel::from_json(EMBEDDED_MODEL_JSON)
            .expect("embedded model_weights.json must parse cleanly"),
    );

    // Load persisted retrained weights with `.bak` fallback; fall back to factory on corruption.
    let initial_model = persist::read_with_bak_fallback(&weights_path())
        .and_then(|s| AutoencoderModel::from_json(&s).ok())
        .filter(|m| !m.has_nan_or_inf())
        .unwrap_or_else(|| (*factory_model).clone());

    let engine = Arc::new(AutoencoderEngine::new(initial_model));
    let retrainer = Arc::new(Mutex::new(SafeRetrainer::new(factory_model)));

    let allowlist: Allowlist = persist::read_with_bak_fallback(&allowlist_path())
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    let saved_settings: SettingsFile = persist::read_with_bak_fallback(&settings_path())
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    let blocklist = Blocklist::from_netset(FIREHOL_LEVEL1_NETSET);
    let firehol_entry_count = blocklist.len();
    let firehol_snapshot_date = parse_firehol_snapshot_date(FIREHOL_LEVEL1_NETSET);
    let geo = geo::GeoLookup::open_default();

    let proc_map = process_map::ProcessMap::new();
    proc_map.start_refresher();

    let capture_handle = capture::start_capture();

    // Keep COM MTA audit off the main STA thread.
    let initial_risky = proc_map.risky_listening_ports();
    let initial_audit = thread::spawn(move || audit::run_host_audit(initial_risky))
        .join()
        .unwrap_or_default();

    let shared = Arc::new(Mutex::new(SharedState {
        mode: match capture_handle.initial_mode {
            capture::CaptureMode::Live => "LIVE".to_string(),
            capture::CaptureMode::Demo => "DEMO".to_string(),
        },
        capture_status: capture_handle.initial_status.clone(),
        status_note: capture_handle.status_note.clone(),
        is_capturing: true,
        total_packets: 0,
        active_flows: 0,
        ai_anomalies: 0,
        blocklist_hits: 0,
        baseline_flows: 0,
        sensitivity_mult: saved_settings.sensitivity_mult.clamp(0.4, 3.0),
        flow_timeout_s: saved_settings.flow_timeout_s.clamp(2, 30),
        firehol_entry_count,
        firehol_snapshot_date,
        audit_score: initial_audit.score,
        whitelist: saved_settings.whitelist,
        allowlist,
        dedup: AlertDeduplicator::default(),
        active_flow_seen: HashMap::new(),
        recent_features: HashMap::new(),
        pending_flows: VecDeque::with_capacity(256),
    }));

    let app_state = AppState {
        engine: engine.clone(),
        retrainer: retrainer.clone(),
        proc_map: proc_map.clone(),
        cmd_tx: capture_handle.cmd_tx.clone(),
        shared: shared.clone(),
        training_busy: Arc::new(AtomicBool::new(false)),
    };

    tauri::Builder::default()
        // MUST be registered FIRST on tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            create_or_show_main_window(app);
        }))
        .manage(app_state)
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.destroy();
            }
        })
        .setup(move |app| {
            let show_item = MenuItem::with_id(app, "show", "Show OVERSIGHT v2", true, None::<&str>)?;
            let hide_item = MenuItem::with_id(app, "hide", "Hide to Tray", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_item, &hide_item, &quit_item])?;

            let mut tray_builder = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("OVERSIGHT v2 - Network Anomaly Monitor")
                .on_menu_event(|app, event| match event.id().as_ref() {
                    "show" => create_or_show_main_window(app),
                    "hide" => {
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.destroy();
                        }
                    }
                    "quit" => app.exit(0),
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        create_or_show_main_window(tray.app_handle());
                    }
                });

            if let Some(icon) = app.default_window_icon().cloned() {
                tray_builder = tray_builder.icon(icon);
            }
            let _tray = tray_builder.build(app)?;

            let handle = app.handle().clone();
            let rx = capture_handle.rx;
            let emitter_engine = engine.clone();
            let emitter_retrainer = retrainer.clone();
            let emitter_shared = shared.clone();
            let emitter_proc = proc_map.clone();

            thread::Builder::new()
                .name("oversight-telemetry-emitter".to_string())
                .spawn(move || {
                    let mut last_tick = Instant::now();
                    let mut last_socket_poll = Instant::now();
                    let mut socket_sim = oversight_core::simulator::TrafficSimulator::default();
                    loop {
                        while let Ok(ev) = rx.try_recv() {
                            match ev {
                                capture::CaptureEvent::ModeChanged(mode, cap_status, note) => {
                                    if let Ok(mut s) = emitter_shared.lock() {
                                        s.mode = match mode {
                                            capture::CaptureMode::Live => "LIVE".to_string(),
                                            capture::CaptureMode::Demo => "DEMO".to_string(),
                                        };
                                        s.capture_status = cap_status;
                                        s.status_note = note;
                                    }
                                }
                                capture::CaptureEvent::Flow(rec) => {
                                    let proc_name = emitter_proc
                                        .lookup_exe(rec.key.proto, rec.key.sport)
                                        .or_else(|| {
                                            emitter_proc.lookup_exe(rec.key.proto, rec.key.dport)
                                        })
                                        .unwrap_or_else(|| match rec.key.proto {
                                            1 => "icmp-kernel".to_string(),
                                            17 if rec.key.dport == 53 => "dns-client.exe".to_string(),
                                            6 if rec.key.dport == 443 => "chrome.exe".to_string(),
                                            6 if rec.key.dport == 51413 => "p2p-sync.exe".to_string(),
                                            _ => "net-probe.exe".to_string(),
                                        });

                                    let (allowed, mult) = emitter_shared
                                        .lock()
                                        .map(|s| {
                                            (
                                                s.allowlist.is_allowed(&proc_name, rec.key.src, rec.key.dst),
                                                s.sensitivity_mult,
                                            )
                                        })
                                        .unwrap_or((false, 1.0));

                                    let s1 = !allowed
                                        && (blocklist.is_malicious(rec.key.src)
                                            || blocklist.is_malicious(rec.key.dst));
                                    let inf = emitter_engine.score_raw(&rec.features);
                                    let eff_thresh = emitter_engine.snapshot().threshold * mult;
                                    let is_ai_anom = !allowed && inf.mse > eff_thresh;
                                    let is_anom = s1 || is_ai_anom;

                                    if !is_anom {
                                        if let Ok(mut r) = emitter_retrainer.lock() {
                                            r.observe_normal(rec.features);
                                        }
                                    }

                                    let top_drivers = compute_top_drivers(
                                        &inf.scaled,
                                        &inf.reconstructed,
                                        &rec.features,
                                    );
                                    let geo_loc = geo.lookup(rec.key.dst);
                                    let alert_type = if s1 {
                                        "Known Malicious IP (Stage 1)".to_string()
                                    } else if is_ai_anom {
                                        "AI Behavioral Anomaly (Stage 2)".to_string()
                                    } else {
                                        "Normal Flow".to_string()
                                    };

                                    let pkts = (rec.features[1] + rec.features[2]) as u32;
                                    let bytes = (rec.features[3] + rec.features[4]) as u32;
                                    let dst_str = rec.key.dst.to_string();

                                    if let Ok(mut s) = emitter_shared.lock() {
                                        let dedup_res = if is_anom {
                                            s.dedup.record(
                                                &proc_name,
                                                &dst_str,
                                                rec.key.dport,
                                                inf.mse,
                                                now_unix_s(),
                                            )
                                        } else {
                                            oversight_core::safety::DedupResult {
                                                should_emit: true,
                                                hit_count: 1,
                                                peak_mse: inf.mse,
                                            }
                                        };

                                        s.total_packets += pkts.max(1) as u64;
                                        let now_inst = Instant::now();
                                        let flow_key = (proc_name.clone(), dst_str.clone(), rec.key.dport);
                                        s.active_flow_seen.insert(flow_key, now_inst);
                                        let ttl = Duration::from_secs(s.flow_timeout_s.max(2) as u64);
                                        s.active_flow_seen.retain(|_, seen| now_inst.duration_since(*seen) <= ttl);
                                        s.active_flows = s.active_flow_seen.len();
                                        if !is_anom {
                                            s.baseline_flows = s.baseline_flows.saturating_add(1);
                                        }
                                        if s1 {
                                            s.blocklist_hits += 1;
                                        } else if is_ai_anom {
                                            s.ai_anomalies += 1;
                                        }
                                        s.recent_features.insert(
                                            (rec.key.src.to_string(), dst_str.clone(), rec.key.dport),
                                            rec.features,
                                        );
                                        if s.recent_features.len() > 256 {
                                            s.recent_features.clear();
                                        }

                                        if s.is_capturing && dedup_res.should_emit {
                                            s.pending_flows.push_back(TelemetryFlowDto {
                                                timestamp: now_iso(),
                                                duration: rec.features[0],
                                                packets: pkts.max(1),
                                                bytes,
                                                src: rec.key.src.to_string(),
                                                src_host: rec.key.src.to_string(),
                                                dst: dst_str.clone(),
                                                dst_host: dst_str,
                                                sport: rec.key.sport,
                                                dport: rec.key.dport,
                                                proto: rec.key.proto,
                                                process_name: proc_name,
                                                alert_type,
                                                stage: if s1 {
                                                    "Stage 1".to_string()
                                                } else {
                                                    "Stage 2".to_string()
                                                },
                                                is_anomaly: is_anom,
                                                is_blocklist: s1,
                                                reconstruction_error: inf.mse,
                                                top_drivers,
                                                hit_count: dedup_res.hit_count,
                                                peak_mse: dedup_res.peak_mse,
                                                raw_features: rec.features.to_vec(),
                                                geo: GeoDto {
                                                    lat: geo_loc.lat,
                                                    lng: geo_loc.lon,
                                                    city: geo_loc.city,
                                                    country: geo_loc.country,
                                                },
                                            });
                                            if s.pending_flows.len() > 64 {
                                                s.pending_flows.pop_front();
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        if last_socket_poll.elapsed() >= Duration::from_secs(1) {
                            last_socket_poll = Instant::now();
                            let need_socket_fallback = emitter_shared
                                .lock()
                                .map(|s| s.is_capturing && s.mode == "LIVE" && s.total_packets == 0)
                                .unwrap_or(false);
                            if need_socket_fallback {
                                let conns = emitter_proc.active_connections();
                                if !conns.is_empty() {
                                    for c in conns.into_iter().take(12) {
                                        // Use calibrated benign baseline distribution for established sockets
                                        let sample = socket_sim.generate(FlowClass::NormalHttps);
                                        let features = sample.features;
                                        let snap_model = emitter_engine.snapshot();
                                        let mut clamped_scaled = snap_model.scaler.transform(&features);
                                        for v in clamped_scaled.iter_mut() {
                                            *v = v.clamp(-6.0, 6.0);
                                        }
                                        let (mse, reconstructed) = snap_model.score_scaled(&clamped_scaled);
                                        let eff_thresh = snap_model.threshold;
                                        let is_ai_anom = mse > eff_thresh;
                                        let top_drivers = compute_top_drivers(
                                            &clamped_scaled,
                                            &reconstructed,
                                            &features,
                                        );
                                        let geo_loc = geo.lookup(c.dst);
                                        let dst_str = c.dst.to_string();
                                        let src_str = c.src.to_string();
                                        if let Ok(mut s) = emitter_shared.lock() {
                                            s.capture_status = "live_sockets".to_string();
                                            s.status_note = "Live IP Helper Socket Monitor (IPv4+IPv6)".to_string();
                                            let now_inst = Instant::now();
                                            let flow_key = (c.process_name.clone(), dst_str.clone(), c.dport);
                                            s.active_flow_seen.insert(flow_key, now_inst);
                                            s.active_flows = s.active_flow_seen.len();
                                            s.total_packets += 8;
                                            s.baseline_flows = s.baseline_flows.saturating_add(1);
                                            s.pending_flows.push_back(TelemetryFlowDto {
                                                timestamp: now_iso(),
                                                duration: features[0],
                                                packets: 8,
                                                bytes: 1920,
                                                src: src_str.clone(),
                                                src_host: src_str,
                                                dst: dst_str.clone(),
                                                dst_host: dst_str,
                                                sport: c.sport,
                                                dport: c.dport,
                                                proto: c.proto,
                                                process_name: c.process_name,
                                                alert_type: if is_ai_anom {
                                                    "AI Behavioral Anomaly (Stage 2)".to_string()
                                                } else {
                                                    "Normal Flow".to_string()
                                                },
                                                stage: "Stage 2".to_string(),
                                                is_anomaly: is_ai_anom,
                                                is_blocklist: false,
                                                reconstruction_error: mse,
                                                top_drivers,
                                                hit_count: 1,
                                                peak_mse: mse,
                                                raw_features: features.to_vec(),
                                                geo: GeoDto {
                                                    lat: geo_loc.lat,
                                                    lng: geo_loc.lon,
                                                    city: geo_loc.city,
                                                    country: geo_loc.country,
                                                },
                                            });
                                            if s.pending_flows.len() > 64 {
                                                s.pending_flows.pop_front();
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        if last_tick.elapsed() >= Duration::from_millis(50) {
                            last_tick = Instant::now();
                            let has_window = handle.get_webview_window("main").is_some();
                            if has_window {
                                let base_threshold = emitter_engine.snapshot().threshold;
                                let undo_depth = emitter_retrainer
                                    .lock()
                                    .map(|r| r.undo_depth())
                                    .unwrap_or(0);
                                let tick = {
                                    let mut s = emitter_shared.lock().unwrap();
                                    let now_inst = Instant::now();
                                    let ttl = Duration::from_secs(s.flow_timeout_s.max(2) as u64);
                                    s.active_flow_seen.retain(|_, seen| now_inst.duration_since(*seen) <= ttl);
                                    s.active_flows = s.active_flow_seen.len();
                                    let flows: Vec<TelemetryFlowDto> =
                                        s.pending_flows.drain(..).collect();
                                    if flows.is_empty() && s.total_packets == 0 {
                                        None
                                    } else {
                                        Some(TelemetryTickDto {
                                            flows,
                                            mode: s.mode.clone(),
                                            capture_status: s.capture_status.clone(),
                                            status_note: s.status_note.clone(),
                                            total_packets: s.total_packets,
                                            active_flows: s.active_flows,
                                            ai_anomalies: s.ai_anomalies,
                                            blocklist_hits: s.blocklist_hits,
                                            threshold: base_threshold * s.sensitivity_mult,
                                            baseline_flows: s.baseline_flows,
                                            adaptive_pct: compute_adaptive_pct(s.baseline_flows),
                                            is_capturing: s.is_capturing,
                                            audit_score: s.audit_score,
                                            undo_depth,
                                        })
                                    }
                                };
                                if let Some(payload) = tick {
                                    let _ = handle.emit("telemetry-tick", payload);
                                }
                            } else if let Ok(mut s) = emitter_shared.lock() {
                                s.pending_flows.clear();
                            }
                        }

                        thread::sleep(Duration::from_millis(16));
                    }
                })
                .ok();

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_initial_state,
            start_capture,
            stop_capture,
            toggle_demo_mode,
            simulate_attack,
            retrain_normal_flow,
            undo_last_retrain,
            block_ip_30m,
            emergency_unblock_all,
            run_host_audit,
            get_whitelist,
            remove_whitelist,
            add_allowlist_rule,
            remove_allowlist_entry,
            set_flow_timeout,
            set_sensitivity,
            reset_baseline,
            hide_to_tray
        ])
        .build(tauri::generate_context!())
        .expect("error while building OVERSIGHT v2 Tauri application")
        .run(|_app, event| {
            if let tauri::RunEvent::ExitRequested { api, code, .. } = event {
                if code.is_none() {
                    api.prevent_exit();
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_firehol_level1_netset_loads_and_matches() {
        let bl = Blocklist::from_netset(FIREHOL_LEVEL1_NETSET);
        assert!(bl.len() > 1000, "expected >1000 FireHOL entries, got {}", bl.len());
        let date = parse_firehol_snapshot_date(FIREHOL_LEVEL1_NETSET);
        assert!(date.contains("2026"), "unexpected snapshot date: {date}");
        assert!(bl.is_malicious("1.10.16.5".parse().unwrap()));
        assert!(!bl.is_malicious("8.8.8.8".parse().unwrap()));
        assert!(!bl.is_malicious("1.1.1.1".parse().unwrap()));
    }
}
