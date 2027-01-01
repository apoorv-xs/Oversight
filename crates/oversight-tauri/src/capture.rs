//! Zero-crash packet capture with hardened `%SystemRoot%\System32\Npcap\wpcap.dll`
//! probing (mitigating DLL search-order hijacking) and automatic Demo Mode fallback.

use std::ffi::{c_char, c_int, c_void, CStr};
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use crossbeam_channel::{bounded, Receiver, Sender, TrySendError};
use oversight_core::flow::{FlowManager, FlowRecord};
use oversight_core::simulator::{FlowClass, TrafficSimulator};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureMode {
    Live,
    Demo,
}

#[derive(Debug, Clone)]
pub enum CaptureEvent {
    Flow(FlowRecord),
    ModeChanged(CaptureMode, String, String),
}

#[derive(Debug, Clone, Copy)]
pub enum CaptureCommand {
    Simulate(FlowClass),
    #[allow(dead_code)]
    Stop,
}

pub struct CaptureHandle {
    pub rx: Receiver<CaptureEvent>,
    pub cmd_tx: Sender<CaptureCommand>,
    pub initial_mode: CaptureMode,
    pub initial_status: String,
    pub status_note: String,
}

/// Resolve the explicit system path `%SystemRoot%\System32\Npcap\wpcap.dll`
/// first so we avoid untrusted DLL search-order hijacking.
#[cfg(target_os = "windows")]
pub fn explicit_wpcap_path() -> Option<PathBuf> {
    let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let npcap_path = PathBuf::from(&sysroot)
        .join("System32")
        .join("Npcap")
        .join("wpcap.dll");
    if npcap_path.exists() {
        return Some(npcap_path);
    }
    let sys32_path = PathBuf::from(&sysroot).join("System32").join("wpcap.dll");
    if sys32_path.exists() {
        return Some(sys32_path);
    }
    None
}

#[cfg(not(target_os = "windows"))]
pub fn explicit_wpcap_path() -> Option<PathBuf> {
    None
}

/// Probe `wpcap.dll` via explicit full path + `LOAD_LIBRARY_SEARCH_SYSTEM32`
/// before calling any pcap symbol.
#[cfg(target_os = "windows")]
pub fn probe_wpcap_available() -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::FreeLibrary;
    use windows::Win32::System::LibraryLoader::{
        LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };

    let Some(full_path) = explicit_wpcap_path() else {
        return false;
    };
    let wide: Vec<u16> = full_path
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();

    unsafe {
        match LoadLibraryExW(
            PCWSTR(wide.as_ptr()),
            None,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        ) {
            Ok(module) => {
                let _ = FreeLibrary(module);
                true
            }
            Err(_) => false,
        }
    }
}

#[cfg(not(target_os = "windows"))]
pub fn probe_wpcap_available() -> bool {
    false
}

pub fn start_capture() -> CaptureHandle {
    let (tx, rx) = bounded::<CaptureEvent>(512);
    let (cmd_tx, cmd_rx) = bounded::<CaptureCommand>(64);

    let wpcap_present = probe_wpcap_available();
    let initial_mode = CaptureMode::Demo;
    let initial_status;
    let status_note;

    if wpcap_present {
        initial_status = "probing".to_string();
        status_note = "Npcap detected; probing capture interface".to_string();
    } else {
        initial_status = "npcap_missing".to_string();
        status_note = "Npcap not found; running Demo Mode simulator".to_string();
    }

    thread::Builder::new()
        .name("oversight-capture".to_string())
        .spawn(move || {
            #[cfg(target_os = "windows")]
            if wpcap_present {
                if run_live_wpcap(&tx, &cmd_rx) {
                    return;
                }
            }
            run_demo_loop(&tx, &cmd_rx);
        })
        .ok();

    CaptureHandle {
        rx,
        cmd_tx,
        initial_mode,
        initial_status,
        status_note,
    }
}

fn run_demo_loop(tx: &Sender<CaptureEvent>, cmd_rx: &Receiver<CaptureCommand>) {
    let mut sim = TrafficSimulator::default();
    let mut last_emit = Instant::now();

    loop {
        while let Ok(cmd) = cmd_rx.try_recv() {
            match cmd {
                CaptureCommand::Stop => return,
                CaptureCommand::Simulate(class) => {
                    let burst = match class {
                        FlowClass::SynScan | FlowClass::PortSweep => 4,
                        FlowClass::IcmpFlood => 3,
                        _ => 2,
                    };
                    for _ in 0..burst {
                        let f = sim.generate(class);
                        let _ = tx.try_send(CaptureEvent::Flow(FlowRecord {
                            key: f.key,
                            features: f.features,
                        }));
                    }
                }
            }
        }

        if last_emit.elapsed() >= Duration::from_millis(420) {
            last_emit = Instant::now();
            let f = sim.next_flow();
            let rec = FlowRecord {
                key: f.key,
                features: f.features,
            };
            match tx.try_send(CaptureEvent::Flow(rec)) {
                Ok(_) | Err(TrySendError::Full(_)) => {}
                Err(TrySendError::Disconnected(_)) => return,
            }
        }

        thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(target_os = "windows")]
#[repr(C)]
struct PcapIf {
    next: *mut PcapIf,
    name: *mut c_char,
    description: *mut c_char,
    addresses: *mut c_void,
    flags: u32,
}

#[cfg(target_os = "windows")]
#[repr(C)]
struct PcapPktHdr {
    ts_sec: i32,
    ts_usec: i32,
    caplen: u32,
    len: u32,
}

#[cfg(target_os = "windows")]
fn run_live_wpcap(tx: &Sender<CaptureEvent>, cmd_rx: &Receiver<CaptureCommand>) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::{s, PCWSTR};
    use windows::Win32::Foundation::FreeLibrary;
    use windows::Win32::System::LibraryLoader::{
        GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
        LOAD_LIBRARY_SEARCH_SYSTEM32,
    };

    type FnFindAllDevs = unsafe extern "C" fn(*mut *mut PcapIf, *mut c_char) -> c_int;
    type FnFreeAllDevs = unsafe extern "C" fn(*mut PcapIf);
    type FnOpenLive =
        unsafe extern "C" fn(*const c_char, c_int, c_int, c_int, *mut c_char) -> *mut c_void;
    type FnNextEx =
        unsafe extern "C" fn(*mut c_void, *mut *mut PcapPktHdr, *mut *const u8) -> c_int;
    type FnClose = unsafe extern "C" fn(*mut c_void);

    let Some(full_path) = explicit_wpcap_path() else {
        return false;
    };
    let wide: Vec<u16> = full_path
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();

    unsafe {
        let Ok(module) = LoadLibraryExW(
            PCWSTR(wide.as_ptr()),
            None,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        ) else {
            return false;
        };

        let find_all: Option<FnFindAllDevs> =
            GetProcAddress(module, s!("pcap_findalldevs")).map(|f| std::mem::transmute(f));
        let free_all: Option<FnFreeAllDevs> =
            GetProcAddress(module, s!("pcap_freealldevs")).map(|f| std::mem::transmute(f));
        let open_live: Option<FnOpenLive> =
            GetProcAddress(module, s!("pcap_open_live")).map(|f| std::mem::transmute(f));
        let next_ex: Option<FnNextEx> =
            GetProcAddress(module, s!("pcap_next_ex")).map(|f| std::mem::transmute(f));
        let close: Option<FnClose> =
            GetProcAddress(module, s!("pcap_close")).map(|f| std::mem::transmute(f));

        let (Some(find_all), Some(free_all), Some(open_live), Some(next_ex), Some(close)) =
            (find_all, free_all, open_live, next_ex, close)
        else {
            let _ = FreeLibrary(module);
            return false;
        };

        let mut errbuf = [0 as c_char; 256];
        let mut devs: *mut PcapIf = std::ptr::null_mut();
        if find_all(&mut devs, errbuf.as_mut_ptr()) != 0 || devs.is_null() {
            let _ = tx.try_send(CaptureEvent::ModeChanged(
                CaptureMode::Demo,
                "npcap_admin_only".to_string(),
                "Npcap returned no active interfaces; switched to Demo Mode".to_string(),
            ));
            let _ = FreeLibrary(module);
            return false;
        }

        // Prefer active default-route physical NIC GUID over first virtual adapter.
        let preferred_guids = active_adapter_guids();
        let mut candidates: Vec<(*mut PcapIf, String, String)> = Vec::new();
        let mut cur = devs;
        while !cur.is_null() {
            if !(*cur).name.is_null() {
                let name = CStr::from_ptr((*cur).name).to_string_lossy().into_owned();
                let desc = if !(*cur).description.is_null() {
                    CStr::from_ptr((*cur).description).to_string_lossy().into_owned()
                } else {
                    name.clone()
                };
                candidates.push((cur, name, desc));
            }
            cur = (*cur).next;
        }
        let chosen_idx = pick_best_adapter_index(
            &candidates
                .iter()
                .map(|(_, n, d)| (n.as_str(), d.as_str()))
                .collect::<Vec<_>>(),
            &preferred_guids,
        );
        let Some((selected, _, _)) = chosen_idx.map(|i| &candidates[i]) else {
            free_all(devs);
            let _ = FreeLibrary(module);
            return false;
        };
        let selected = *selected;

        if (*selected).name.is_null() {
            free_all(devs);
            let _ = FreeLibrary(module);
            return false;
        }

        let handle = open_live((*selected).name, 65535, 0, 100, errbuf.as_mut_ptr());
        let dev_desc = if !(*selected).description.is_null() {
            CStr::from_ptr((*selected).description)
                .to_string_lossy()
                .into_owned()
        } else {
            CStr::from_ptr((*selected).name)
                .to_string_lossy()
                .into_owned()
        };
        free_all(devs);

        if handle.is_null() {
            let _ = tx.try_send(CaptureEvent::ModeChanged(
                CaptureMode::Demo,
                "npcap_admin_only".to_string(),
                "Capture requires elevated Npcap access; running Demo Mode".to_string(),
            ));
            let _ = FreeLibrary(module);
            return false;
        }

        let _ = tx.try_send(CaptureEvent::ModeChanged(
            CaptureMode::Live,
            "live".to_string(),
            format!("Live Npcap: {dev_desc}"),
        ));

        let mut flow_mgr = FlowManager::new(5.0);
        let mut sim = TrafficSimulator::default();
        let start = Instant::now();
        let mut last_flush = Instant::now();

        loop {
            while let Ok(cmd) = cmd_rx.try_recv() {
                match cmd {
                    CaptureCommand::Stop => {
                        close(handle);
                        let _ = FreeLibrary(module);
                        return true;
                    }
                    CaptureCommand::Simulate(class) => {
                        for _ in 0..3 {
                            let f = sim.generate(class);
                            let _ = tx.try_send(CaptureEvent::Flow(FlowRecord {
                                key: f.key,
                                features: f.features,
                            }));
                        }
                    }
                }
            }

            let mut hdr: *mut PcapPktHdr = std::ptr::null_mut();
            let mut data: *const u8 = std::ptr::null();
            let rc = next_ex(handle, &mut hdr, &mut data);
            if rc == 1 && !hdr.is_null() && !data.is_null() {
                let len = ((*hdr).caplen as usize).min(65535);
                let frame = std::slice::from_raw_parts(data, len);
                let now_s = start.elapsed().as_secs_f64();
                let _ = flow_mgr.ingest_ethernet(frame, now_s);
            } else if rc < 0 {
                let _ = tx.try_send(CaptureEvent::ModeChanged(
                    CaptureMode::Demo,
                    "npcap_admin_only".to_string(),
                    "Live capture stopped; switched to Demo Mode".to_string(),
                ));
                close(handle);
                let _ = FreeLibrary(module);
                return false;
            }

            if last_flush.elapsed() >= Duration::from_millis(500) {
                last_flush = Instant::now();
                let now_s = start.elapsed().as_secs_f64();
                for rec in flow_mgr.drain_expired(now_s) {
                    if let Err(TrySendError::Disconnected(_)) = tx.try_send(CaptureEvent::Flow(rec))
                    {
                        close(handle);
                        let _ = FreeLibrary(module);
                        return true;
                    }
                }
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn active_adapter_guids() -> Vec<String> {
    use windows::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::WinSock::AF_UNSPEC;

    let mut guids = Vec::new();
    let mut buf_len: u32 = 16 * 1024;
    let mut buf = vec![0u8; buf_len as usize];
    unsafe {
        let mut ret = GetAdaptersAddresses(
            AF_UNSPEC.0 as u32,
            GAA_FLAG_INCLUDE_GATEWAYS,
            None,
            Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
            &mut buf_len,
        );
        if ret == ERROR_BUFFER_OVERFLOW.0 {
            buf.resize(buf_len as usize, 0u8);
            ret = GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                GAA_FLAG_INCLUDE_GATEWAYS,
                None,
                Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut buf_len,
            );
        }
        if ret != 0 {
            return guids;
        }
        let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !cur.is_null() {
            let a = &*cur;
            if a.OperStatus == IfOperStatusUp && !a.FirstGatewayAddress.is_null() {
                let desc = a.Description.to_string().unwrap_or_default().to_ascii_lowercase();
                let friendly = a.FriendlyName.to_string().unwrap_or_default().to_ascii_lowercase();
                let is_virtual = desc.contains("loopback")
                    || desc.contains("wan miniport")
                    || desc.contains("bluetooth")
                    || desc.contains("virtual")
                    || desc.contains("hyper-v")
                    || friendly.contains("wsl")
                    || friendly.contains("vethernet");
                if !is_virtual {
                    if let Ok(name) = a.AdapterName.to_string() {
                        guids.push(name.to_ascii_lowercase());
                    }
                }
            }
            cur = a.Next;
        }
    }
    guids
}

#[cfg(not(target_os = "windows"))]
fn active_adapter_guids() -> Vec<String> {
    Vec::new()
}

pub fn pick_best_adapter_index(
    candidates: &[(&str, &str)],
    preferred_guids: &[String],
) -> Option<usize> {
    for guid in preferred_guids {
        let g = guid.to_ascii_lowercase();
        if let Some((idx, _)) = candidates
            .iter()
            .enumerate()
            .find(|(_, (name, _))| name.to_ascii_lowercase().contains(&g))
        {
            return Some(idx);
        }
    }
    // Fallback: prefer Wi-Fi / Ethernet over virtual/miniport/bluetooth/loopback
    candidates
        .iter()
        .enumerate()
        .find(|(_, (name, desc))| {
            let s = format!("{name} {desc}").to_ascii_lowercase();
            !s.contains("loopback")
                && !s.contains("miniport")
                && !s.contains("bluetooth")
                && !s.contains("wsl")
                && !s.contains("hyper-v")
                && (s.contains("wi-fi") || s.contains("wireless") || s.contains("ethernet"))
        })
        .or_else(|| {
            candidates
                .iter()
                .enumerate()
                .find(|(_, (name, _))| !name.to_ascii_lowercase().contains("loopback"))
        })
        .map(|(i, _)| i)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_default_route_guid_over_virtual_adapters() {
        let devs = [
            ("\\Device\\NPF_Loopback", "Adapter for loopback"),
            ("\\Device\\NPF_{11111111-1111}", "WAN Miniport (IP)"),
            ("\\Device\\NPF_{22222222-2222}", "Realtek Wi-Fi 6"),
        ];
        let guids = vec!["{22222222-2222}".to_string()];
        assert_eq!(pick_best_adapter_index(&devs, &guids), Some(2));
        assert_eq!(pick_best_adapter_index(&devs, &[]), Some(2));
    }
}
