//! Windows process-to-port attribution powered by native IP Helper APIs
//! (`GetExtendedTcpTable` / `GetExtendedUdpTable`) with zero subprocesses.

use std::collections::{HashMap, HashSet};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, RwLock,
};
use std::thread;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct ActiveConnection {
    pub src: std::net::IpAddr,
    pub dst: std::net::IpAddr,
    pub sport: u16,
    pub dport: u16,
    pub proto: u8,
    pub process_name: String,
}

#[derive(Debug, Default, Clone)]
struct TableSnapshot {
    /// `(protocol_num, local_port) -> pid`
    port_to_pid: HashMap<(u8, u16), u32>,
    /// `pid -> exe_name`
    pid_to_name: HashMap<u32, String>,
    /// Risky listening TCP ports currently open on this host (e.g. 3389, 445).
    risky_listening_ports: Vec<u16>,
    /// Active established IPv4/IPv6 TCP connections for live socket fallback.
    active_conns: Vec<ActiveConnection>,
    /// Count of active socket entries.
    total_sockets: usize,
}

#[derive(Clone)]
pub struct ProcessMap {
    inner: Arc<RwLock<TableSnapshot>>,
    stop_flag: Arc<AtomicBool>,
}

impl Default for ProcessMap {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessMap {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(TableSnapshot::default())),
            stop_flag: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Spawn the 1000 ms background refresher thread.
    pub fn start_refresher(&self) {
        let inner = self.inner.clone();
        let stop = self.stop_flag.clone();
        thread::Builder::new()
            .name("oversight-procmap".to_string())
            .spawn(move || {
                let mut pid_cache: HashMap<u32, String> = HashMap::new();
                while !stop.load(Ordering::Relaxed) {
                    let snap = collect_snapshot(&mut pid_cache);
                    if let Ok(mut guard) = inner.write() {
                        *guard = snap;
                    }
                    for _ in 0..10 {
                        if stop.load(Ordering::Relaxed) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(100));
                    }
                }
            })
            .ok();
    }

    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::Relaxed);
    }

    /// Look up the executable owning `(proto, local_port)`.
    pub fn lookup_exe(&self, proto: u8, local_port: u16) -> Option<String> {
        let guard = self.inner.read().ok()?;
        let pid = guard.port_to_pid.get(&(proto, local_port))?;
        guard.pid_to_name.get(pid).cloned()
    }

    pub fn risky_listening_ports(&self) -> Vec<u16> {
        self.inner
            .read()
            .map(|g| g.risky_listening_ports.clone())
            .unwrap_or_default()
    }

    pub fn total_sockets(&self) -> usize {
        self.inner.read().map(|g| g.total_sockets).unwrap_or(0)
    }

    pub fn active_connections(&self) -> Vec<ActiveConnection> {
        self.inner
            .read()
            .map(|g| g.active_conns.clone())
            .unwrap_or_default()
    }
}

impl Drop for ProcessMap {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
    }
}

#[cfg(target_os = "windows")]
fn collect_snapshot(pid_cache: &mut HashMap<u32, String>) -> TableSnapshot {
    use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_NOT_SUPPORTED, NO_ERROR};
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6TABLE_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
        MIB_UDP6TABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
        UDP_TABLE_OWNER_PID,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    const MIB_TCP_STATE_LISTEN: u32 = 2;

    let mut port_to_pid: HashMap<(u8, u16), u32> = HashMap::new();
    let mut active_pids: HashSet<u32> = HashSet::new();
    let mut risky_ports: HashSet<u16> = HashSet::new();
    let mut raw_conns: Vec<(std::net::IpAddr, std::net::IpAddr, u16, u16, u8, u32)> = Vec::new();
    let mut total_sockets = 0usize;

    // Helper: read IPv4 TCP table
    unsafe {
        let mut size: u32 = 0;
        let _ = GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if size > 0 {
            let mut buf = vec![0u8; size as usize];
            let ret = GetExtendedTcpTable(
                Some(buf.as_mut_ptr() as *mut _),
                &mut size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if ret == NO_ERROR.0 || ret == ERROR_INSUFFICIENT_BUFFER.0 {
                if buf.len() >= std::mem::size_of::<u32>() {
                    let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                    let rows = std::slice::from_raw_parts(
                        table.table.as_ptr(),
                        table.dwNumEntries as usize,
                    );
                    for row in rows {
                        let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                        let rport = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
                        let pid = row.dwOwningPid;
                        port_to_pid.entry((6, port)).or_insert(pid);
                        active_pids.insert(pid);
                        total_sockets += 1;
                        if row.dwState == MIB_TCP_STATE_LISTEN && (port == 3389 || port == 445) {
                            risky_ports.insert(port);
                        } else if row.dwState == 5 && row.dwRemoteAddr != 0 {
                            let src = std::net::IpAddr::V4(std::net::Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()));
                            let dst = std::net::IpAddr::V4(std::net::Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()));
                            raw_conns.push((src, dst, port, rport, 6, pid));
                        }
                    }
                }
            }
        }
    }

    // Helper: read IPv6 TCP table (treat ERROR_NOT_SUPPORTED as empty)
    unsafe {
        let mut size: u32 = 0;
        let probe = GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET6.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if probe != ERROR_NOT_SUPPORTED.0 && size > 0 {
            let mut buf = vec![0u8; size as usize];
            let ret = GetExtendedTcpTable(
                Some(buf.as_mut_ptr() as *mut _),
                &mut size,
                false,
                AF_INET6.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if ret == NO_ERROR.0 && buf.len() >= std::mem::size_of::<u32>() {
                let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
                let rows = std::slice::from_raw_parts(
                    table.table.as_ptr(),
                    table.dwNumEntries as usize,
                );
                for row in rows {
                    let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                    let rport = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
                    let pid = row.dwOwningPid;
                    port_to_pid.entry((6, port)).or_insert(pid);
                    active_pids.insert(pid);
                    total_sockets += 1;
                    if row.dwState == MIB_TCP_STATE_LISTEN && (port == 3389 || port == 445) {
                        risky_ports.insert(port);
                    } else if row.dwState == 5 {
                        let dst6 = std::net::Ipv6Addr::from(row.ucRemoteAddr);
                        if !dst6.is_unspecified() {
                            let src6 = std::net::Ipv6Addr::from(row.ucLocalAddr);
                            raw_conns.push((
                                std::net::IpAddr::V6(src6),
                                std::net::IpAddr::V6(dst6),
                                port,
                                rport,
                                6,
                                pid,
                            ));
                        }
                    }
                }
            }
        }
    }

    // Helper: read IPv4 UDP table
    unsafe {
        let mut size: u32 = 0;
        let _ = GetExtendedUdpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if size > 0 {
            let mut buf = vec![0u8; size as usize];
            let ret = GetExtendedUdpTable(
                Some(buf.as_mut_ptr() as *mut _),
                &mut size,
                false,
                AF_INET.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if ret == NO_ERROR.0 && buf.len() >= std::mem::size_of::<u32>() {
                let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
                let rows = std::slice::from_raw_parts(
                    table.table.as_ptr(),
                    table.dwNumEntries as usize,
                );
                for row in rows {
                    let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                    let pid = row.dwOwningPid;
                    port_to_pid.entry((17, port)).or_insert(pid);
                    active_pids.insert(pid);
                    total_sockets += 1;
                }
            }
        }
    }

    // Helper: read IPv6 UDP table (treat ERROR_NOT_SUPPORTED as empty)
    unsafe {
        let mut size: u32 = 0;
        let probe = GetExtendedUdpTable(
            None,
            &mut size,
            false,
            AF_INET6.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if probe != ERROR_NOT_SUPPORTED.0 && size > 0 {
            let mut buf = vec![0u8; size as usize];
            let ret = GetExtendedUdpTable(
                Some(buf.as_mut_ptr() as *mut _),
                &mut size,
                false,
                AF_INET6.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if ret == NO_ERROR.0 && buf.len() >= std::mem::size_of::<u32>() {
                let table = &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
                let rows = std::slice::from_raw_parts(
                    table.table.as_ptr(),
                    table.dwNumEntries as usize,
                );
                for row in rows {
                    let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                    let pid = row.dwOwningPid;
                    port_to_pid.entry((17, port)).or_insert(pid);
                    active_pids.insert(pid);
                    total_sockets += 1;
                }
            }
        }
    }

    // Evict dead PIDs to keep memory bounded
    pid_cache.retain(|pid, _| active_pids.contains(pid));

    // Resolve any newly observed PIDs
    let mut pid_to_name: HashMap<u32, String> = HashMap::with_capacity(active_pids.len());
    for pid in active_pids {
        let name = if let Some(cached) = pid_cache.get(&pid) {
            cached.clone()
        } else {
            let resolved = resolve_pid_name(pid, ERROR_ACCESS_DENIED.0);
            pid_cache.insert(pid, resolved.clone());
            resolved
        };
        pid_to_name.insert(pid, name);
    }

    let mut risky_listening_ports: Vec<u16> = risky_ports.into_iter().collect();
    risky_listening_ports.sort_unstable();

    let active_conns: Vec<ActiveConnection> = raw_conns
        .into_iter()
        .take(64)
        .map(|(src, dst, sport, dport, proto, pid)| ActiveConnection {
            src,
            dst,
            sport,
            dport,
            proto,
            process_name: pid_to_name
                .get(&pid)
                .cloned()
                .unwrap_or_else(|| format!("pid:{pid}")),
        })
        .collect();

    TableSnapshot {
        port_to_pid,
        pid_to_name,
        risky_listening_ports,
        active_conns,
        total_sockets,
    }
}

#[cfg(target_os = "windows")]
fn resolve_pid_name(pid: u32, access_denied_code: u32) -> String {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_FORMAT,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    if pid == 0 {
        return "System Idle".to_string();
    }
    if pid == 4 {
        return "System".to_string();
    }

    unsafe {
        match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            Ok(handle) => {
                let mut buf = [0u16; 512];
                let mut size = buf.len() as u32;
                let ok = QueryFullProcessImageNameW(
                    handle,
                    PROCESS_NAME_FORMAT(0),
                    PWSTR(buf.as_mut_ptr()),
                    &mut size,
                );
                let _ = CloseHandle(handle);
                if ok.is_ok() && size > 0 {
                    let full = String::from_utf16_lossy(&buf[..size as usize]);
                    full.rsplit(['\\', '/'])
                        .next()
                        .unwrap_or(&full)
                        .to_string()
                } else {
                    "System / Protected".to_string()
                }
            }
            Err(err) => {
                if err.code().0 as u32 == access_denied_code
                    || (err.code().0 & 0xFFFF) as u32 == access_denied_code
                {
                    "System / Protected".to_string()
                } else {
                    format!("pid:{pid}")
                }
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn collect_snapshot(_pid_cache: &mut HashMap<u32, String>) -> TableSnapshot {
    TableSnapshot::default()
}
