//! Native Windows host security audit, anti-lockout firewall guard, rule
//! grouping with expiry persistence, startup reconciliation, and on-demand
//! `--fw-helper` elevation via `ShellExecuteW("runas")`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::persist;

pub const FW_RULE_GROUP: &str = "OVERSIGHT v2 Temporary Blocks";

#[derive(Debug, Clone)]
pub struct HostAuditReport {
    pub score: u8,
    pub fw_domain: bool,
    pub fw_private: bool,
    pub fw_public: bool,
    pub uac_enabled: bool,
    pub is_elevated: bool,
    pub risky_ports: Vec<u16>,
    pub notes: Vec<String>,
}

impl Default for HostAuditReport {
    fn default() -> Self {
        Self {
            score: 100,
            fw_domain: true,
            fw_private: true,
            fw_public: true,
            uac_enabled: true,
            is_elevated: false,
            risky_ports: Vec::new(),
            notes: vec!["Pending initial scan".to_string()],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallBlockRecord {
    pub rule_name: String,
    pub ip: String,
    pub expires_at_unix: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FirewallStateFile {
    pub blocks: Vec<FirewallBlockRecord>,
}

fn firewall_state_path() -> PathBuf {
    persist::appdata_dir().join("firewall_state.json")
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn load_firewall_state() -> FirewallStateFile {
    let path = firewall_state_path();
    persist::read_with_bak_fallback(&path)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_firewall_state(state: &FirewallStateFile) {
    let path = firewall_state_path();
    if let Ok(json) = serde_json::to_vec_pretty(state) {
        let _ = persist::atomic_write(&path, &json);
    }
}

/// Hard anti-lockout guard rejecting loopback, link-local, RFC1918 private,
/// CGNAT/Tailscale (100.64.0.0/10), unspecified, multicast, broadcast, and
/// any active local host/gateway/DNS IP.
pub fn validate_block_target(ip: IpAddr, protected_ips: &[IpAddr]) -> Result<(), String> {
    if protected_ips.contains(&ip) {
        return Err(format!(
            "Anti-lockout guard rejected {ip}: protected local host/gateway/DNS address"
        ));
    }

    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                return Err(format!("Anti-lockout guard rejected {ip}: loopback range"));
            }
            if v4.is_link_local() {
                return Err(format!("Anti-lockout guard rejected {ip}: link-local range"));
            }
            if v4.is_private() {
                return Err(format!("Anti-lockout guard rejected {ip}: RFC1918 private range"));
            }
            let oct = v4.octets();
            // CGNAT / Tailscale: 100.64.0.0/10
            if oct[0] == 100 && (64..=127).contains(&oct[1]) {
                return Err(format!(
                    "Anti-lockout guard rejected {ip}: CGNAT/Tailscale range"
                ));
            }
            if v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast() {
                return Err(format!("Anti-lockout guard rejected {ip}: reserved address"));
            }
            Ok(())
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return Err(format!("Anti-lockout guard rejected {ip}: IPv6 loopback"));
            }
            if v6.is_unspecified() || v6.is_multicast() {
                return Err(format!("Anti-lockout guard rejected {ip}: IPv6 reserved address"));
            }
            // fe80::/10 link-local
            let seg0 = v6.segments()[0];
            if (seg0 & 0xffc0) == 0xfe80 {
                return Err(format!("Anti-lockout guard rejected {ip}: IPv6 link-local"));
            }
            // fc00::/7 unique local
            if (seg0 & 0xfe00) == 0xfc00 {
                return Err(format!("Anti-lockout guard rejected {ip}: IPv6 unique local"));
            }
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return validate_block_target(IpAddr::V4(mapped), protected_ips);
            }
            Ok(())
        }
    }
}

pub fn run_host_audit(risky_ports: Vec<u16>) -> HostAuditReport {
    let (fw_domain, fw_private, fw_public) = query_firewall_profiles();
    let uac_enabled = query_uac_enabled();
    let is_elevated = is_process_elevated();

    let mut score: i32 = 100;
    let mut notes = Vec::new();

    if !fw_domain {
        score -= 15;
        notes.push("Domain firewall profile disabled".to_string());
    }
    if !fw_private {
        score -= 20;
        notes.push("Private firewall profile disabled".to_string());
    }
    if !fw_public {
        score -= 25;
        notes.push("Public firewall profile disabled".to_string());
    }
    if !uac_enabled {
        score -= 20;
        notes.push("UAC EnableLUA is disabled".to_string());
    }
    if risky_ports.contains(&3389) {
        score -= 10;
        notes.push("Listening on RDP port 3389".to_string());
    }
    if risky_ports.contains(&445) {
        score -= 10;
        notes.push("Listening on SMB port 445".to_string());
    }
    if notes.is_empty() {
        notes.push("All checked host controls active".to_string());
    }

    HostAuditReport {
        score: score.clamp(0, 100) as u8,
        fw_domain,
        fw_private,
        fw_public,
        uac_enabled,
        is_elevated,
        risky_ports,
        notes,
    }
}

pub fn format_block_request_msg(ip: IpAddr, mins: u32) -> String {
    format!("Requested elevated {mins}m Active Block for {ip}")
}

/// Collect real local unicast IPs, default gateways, and configured DNS servers
/// via Windows IP Helper (`GetAdaptersAddresses`) so anti-lockout validation
/// never runs with an empty protected IP slice.
#[cfg(target_os = "windows")]
pub fn collect_protected_ips() -> Vec<IpAddr> {
    use std::ffi::c_void;
    use windows::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
    };

    unsafe fn sockaddr_to_ip(ptr: *const windows::Win32::Networking::WinSock::SOCKADDR) -> Option<IpAddr> {
        if ptr.is_null() {
            return None;
        }
        let fam = (*ptr).sa_family;
        if fam == AF_INET {
            let sin = &*(ptr as *const SOCKADDR_IN);
            let bytes = sin.sin_addr.S_un.S_addr.to_ne_bytes();
            Some(IpAddr::V4(Ipv4Addr::from(bytes)))
        } else if fam == AF_INET6 {
            let sin6 = &*(ptr as *const SOCKADDR_IN6);
            let bytes = sin6.sin6_addr.u.Byte;
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        } else {
            None
        }
    }

    let mut out = Vec::new();
    let flags = GAA_FLAG_INCLUDE_GATEWAYS;
    let mut buf_len: u32 = 16 * 1024;
    let mut buf: Vec<u8> = vec![0u8; buf_len as usize];

    unsafe {
        let mut ret = GetAdaptersAddresses(
            AF_UNSPEC.0 as u32,
            flags,
            None,
            Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
            &mut buf_len,
        );
        if ret == ERROR_BUFFER_OVERFLOW.0 {
            buf.resize(buf_len as usize, 0u8);
            ret = GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                flags,
                None,
                Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut buf_len,
            );
        }
        if ret != 0 {
            return out;
        }

        let mut curr = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !curr.is_null() {
            let adapter = &*curr;

            let mut ua = adapter.FirstUnicastAddress;
            while !ua.is_null() {
                if let Some(ip) = sockaddr_to_ip((*ua).Address.lpSockaddr) {
                    if !out.contains(&ip) {
                        out.push(ip);
                    }
                }
                ua = (*ua).Next;
            }

            let mut gw = adapter.FirstGatewayAddress;
            while !gw.is_null() {
                if let Some(ip) = sockaddr_to_ip((*gw).Address.lpSockaddr) {
                    if !out.contains(&ip) {
                        out.push(ip);
                    }
                }
                gw = (*gw).Next;
            }

            let mut dns = adapter.FirstDnsServerAddress;
            while !dns.is_null() {
                if let Some(ip) = sockaddr_to_ip((*dns).Address.lpSockaddr) {
                    if !out.contains(&ip) {
                        out.push(ip);
                    }
                }
                dns = (*dns).Next;
            }

            let _ = std::ptr::null::<c_void>();
            curr = adapter.Next;
        }
    }
    out
}

#[cfg(not(target_os = "windows"))]
pub fn collect_protected_ips() -> Vec<IpAddr> {
    Vec::new()
}

/// Apply a temporary block rule with anti-lockout validation.
/// If unprivileged, triggers on-demand UAC elevation via `--fw-helper`.
pub fn block_ip_minutes(ip: IpAddr, minutes: u32) -> Result<String, String> {
    let mins = minutes.clamp(1, 1440);
    let protected = collect_protected_ips();
    validate_block_target(ip, &protected)?;

    if !is_process_elevated() {
        return launch_fw_helper(&["--fw-helper", "block", &ip.to_string(), &mins.to_string()])
            .map(|_| format_block_request_msg(ip, mins));
    }

    apply_firewall_block_rule_elevated(ip, mins)
}

pub fn block_ip_30m(ip: IpAddr) -> Result<String, String> {
    block_ip_minutes(ip, 30)
}

/// Purge all temporary rules in `OVERSIGHT v2 Temporary Blocks`.
/// Triggers on-demand UAC elevation if unprivileged.
pub fn emergency_unblock_all() -> Result<String, String> {
    if !is_process_elevated() {
        return launch_fw_helper(&["--fw-helper", "unblock-all"])
            .map(|_| "Requested elevated Emergency Unblock for all OVERSIGHT rules".to_string());
    }

    purge_firewall_group_elevated()
}

/// Startup reconciliation sweep removing expired rules from persisted state.
pub fn reconcile_expired_rules() {
    let now = now_unix();
    let mut state = load_firewall_state();
    let before = state.blocks.len();
    let expired: Vec<FirewallBlockRecord> = state
        .blocks
        .iter()
        .filter(|b| b.expires_at_unix <= now)
        .cloned()
        .collect();
    if expired.is_empty() {
        return;
    }

    if is_process_elevated() {
        for rec in &expired {
            remove_firewall_rule_by_name(&rec.rule_name);
        }
    }

    state.blocks.retain(|b| b.expires_at_unix > now);
    if state.blocks.len() != before {
        save_firewall_state(&state);
    }
}

/// Handle elevated CLI helper invocation before Tauri GUI startup.
/// Returns `Some(exit_code)` when `--fw-helper` args were provided.
pub fn maybe_run_fw_helper_cli() -> Option<i32> {
    let args: Vec<String> = std::env::args().collect();
    let idx = args.iter().position(|a| a == "--fw-helper")?;
    let sub = args.get(idx + 1).map(|s| s.as_str()).unwrap_or("");
    let res = match sub {
        "block" => {
            let Some(ip_str) = args.get(idx + 2) else {
                return Some(2);
            };
            let mins: u32 = args
                .get(idx + 3)
                .and_then(|s| s.parse().ok())
                .unwrap_or(30)
                .clamp(1, 1440);
            let Ok(ip) = ip_str.parse::<IpAddr>() else {
                return Some(3);
            };
            let protected = collect_protected_ips();
            if validate_block_target(ip, &protected).is_err() {
                return Some(4);
            }
            apply_firewall_block_rule_elevated(ip, mins)
        }
        "unblock-all" => purge_firewall_group_elevated(),
        _ => Err("Unknown --fw-helper action".to_string()),
    };
    if res.is_ok() {
        Some(0)
    } else {
        Some(1)
    }
}

#[cfg(target_os = "windows")]
fn launch_fw_helper(params: &[&str]) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::{w, PCWSTR};
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let exe_w: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let joined = params.join(" ");
    let params_w: Vec<u16> = std::ffi::OsStr::new(&joined)
        .encode_wide()
        .chain(Some(0))
        .collect();

    let res = unsafe {
        ShellExecuteW(
            None,
            w!("runas"),
            PCWSTR(exe_w.as_ptr()),
            PCWSTR(params_w.as_ptr()),
            None,
            SW_HIDE,
        )
    };
    if (res.0 as isize) > 32 {
        Ok(())
    } else {
        Err("Run as Administrator to enable 30-min Active Block (UAC cancelled or denied)".to_string())
    }
}

#[cfg(not(target_os = "windows"))]
fn launch_fw_helper(_params: &[&str]) -> Result<(), String> {
    Err("Run as Administrator to enable 30-min Active Block".to_string())
}

#[cfg(target_os = "windows")]
pub fn is_process_elevated() -> bool {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elev = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elev as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        let _ = CloseHandle(token);
        ok.is_ok() && elev.TokenIsElevated != 0
    }
}

#[cfg(not(target_os = "windows"))]
pub fn is_process_elevated() -> bool {
    false
}

#[cfg(target_os = "windows")]
fn query_uac_enabled() -> bool {
    use windows::core::w;
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD,
    };

    let mut data: u32 = 0;
    let mut size: u32 = std::mem::size_of::<u32>() as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"),
            w!("EnableLUA"),
            RRF_RT_REG_DWORD,
            None,
            Some(&mut data as *mut _ as *mut _),
            Some(&mut size),
        )
    };
    if status == ERROR_SUCCESS {
        data != 0
    } else {
        true
    }
}

#[cfg(not(target_os = "windows"))]
fn query_uac_enabled() -> bool {
    true
}

#[cfg(target_os = "windows")]
fn query_firewall_profiles() -> (bool, bool, bool) {
    use windows::Win32::NetworkManagement::WindowsFirewall::{
        INetFwPolicy2, NetFwPolicy2, NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE,
        NET_FW_PROFILE2_PUBLIC,
    };
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_MULTITHREADED,
    };

    unsafe {
        let init_hr = CoInitializeEx(None, COINIT_MULTITHREADED);
        let res = CoCreateInstance::<_, INetFwPolicy2>(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER);
        let out = match res {
            Ok(policy) => {
                let d = policy
                    .get_FirewallEnabled(NET_FW_PROFILE2_DOMAIN)
                    .map(|b| b.as_bool())
                    .unwrap_or(false);
                let p = policy
                    .get_FirewallEnabled(NET_FW_PROFILE2_PRIVATE)
                    .map(|b| b.as_bool())
                    .unwrap_or(false);
                let pub_p = policy
                    .get_FirewallEnabled(NET_FW_PROFILE2_PUBLIC)
                    .map(|b| b.as_bool())
                    .unwrap_or(false);
                (d, p, pub_p)
            }
            Err(_) => (false, false, false),
        };
        if init_hr.is_ok() {
            CoUninitialize();
        }
        out
    }
}

#[cfg(not(target_os = "windows"))]
fn query_firewall_profiles() -> (bool, bool, bool) {
    (true, true, true)
}

#[cfg(target_os = "windows")]
fn apply_firewall_block_rule_elevated(ip: IpAddr, minutes: u32) -> Result<String, String> {
    use windows::core::BSTR;
    use windows::Win32::Foundation::VARIANT_TRUE;
    use windows::Win32::NetworkManagement::WindowsFirewall::{
        INetFwPolicy2, INetFwRule, NetFwPolicy2, NetFwRule, NET_FW_ACTION_BLOCK,
        NET_FW_PROFILE2_ALL, NET_FW_RULE_DIR_OUT,
    };
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_MULTITHREADED,
    };

    let expires_at = now_unix() + (minutes as u64) * 60;
    let rule_name = format!("OVERSIGHT_BLOCK_{ip}_EXP_{expires_at}");
    let desc = format!("OVERSIGHT v2 temporary block for {ip}, UTC expiry epoch={expires_at}");
    let ip_str = ip.to_string();

    unsafe {
        let init_hr = CoInitializeEx(None, COINIT_MULTITHREADED);
        let outcome = (|| -> Result<String, String> {
            let policy: INetFwPolicy2 =
                CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)
                    .map_err(|e| format!("INetFwPolicy2 unavailable: {e}"))?;
            let rules = policy
                .Rules()
                .map_err(|e| format!("Firewall rules collection failed: {e}"))?;
            let rule: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)
                .map_err(|e| format!("INetFwRule creation failed: {e}"))?;

            rule.SetName(&BSTR::from(rule_name.as_str()))
                .map_err(|e| format!("SetName failed: {e}"))?;
            rule.SetGrouping(&BSTR::from(FW_RULE_GROUP))
                .map_err(|e| format!("SetGrouping failed: {e}"))?;
            rule.SetDescription(&BSTR::from(desc.as_str()))
                .map_err(|e| format!("SetDescription failed: {e}"))?;
            rule.SetRemoteAddresses(&BSTR::from(ip_str.as_str()))
                .map_err(|e| format!("SetRemoteAddresses failed: {e}"))?;
            rule.SetAction(NET_FW_ACTION_BLOCK)
                .map_err(|e| format!("SetAction failed: {e}"))?;
            rule.SetDirection(NET_FW_RULE_DIR_OUT)
                .map_err(|e| format!("SetDirection failed: {e}"))?;
            rule.SetProfiles(NET_FW_PROFILE2_ALL.0)
                .map_err(|e| format!("SetProfiles failed: {e}"))?;
            rule.SetEnabled(VARIANT_TRUE)
                .map_err(|e| format!("SetEnabled failed: {e}"))?;

            rules
                .Add(&rule)
                .map_err(|e| format!("Failed to add firewall rule: {e}"))?;

            let mut state = load_firewall_state();
            state.blocks.push(FirewallBlockRecord {
                rule_name: rule_name.clone(),
                ip: ip_str,
                expires_at_unix: expires_at,
            });
            save_firewall_state(&state);

            Ok(format!("Active Block applied: {rule_name} ({minutes}m)"))
        })();
        if init_hr.is_ok() {
            CoUninitialize();
        }
        outcome
    }
}

#[cfg(not(target_os = "windows"))]
fn apply_firewall_block_rule_elevated(ip: IpAddr, minutes: u32) -> Result<String, String> {
    Ok(format!("Simulated block rule for {ip} ({minutes}m)"))
}

#[cfg(target_os = "windows")]
fn remove_firewall_rule_by_name(name: &str) {
    use windows::core::BSTR;
    use windows::Win32::NetworkManagement::WindowsFirewall::{INetFwPolicy2, NetFwPolicy2};
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_MULTITHREADED,
    };

    unsafe {
        let init_hr = CoInitializeEx(None, COINIT_MULTITHREADED);
        if let Ok(policy) =
            CoCreateInstance::<_, INetFwPolicy2>(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)
        {
            if let Ok(rules) = policy.Rules() {
                let _ = rules.Remove(&BSTR::from(name));
            }
        }
        if init_hr.is_ok() {
            CoUninitialize();
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn remove_firewall_rule_by_name(_name: &str) {}

#[cfg(target_os = "windows")]
fn purge_firewall_group_elevated() -> Result<String, String> {
    use windows::core::{BSTR, Interface};
    use windows::Win32::NetworkManagement::WindowsFirewall::{
        INetFwPolicy2, INetFwRule, NetFwPolicy2,
    };
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_MULTITHREADED,
    };
    use windows::Win32::System::Ole::IEnumVARIANT;
    use windows::Win32::System::Variant::VARIANT;

    let mut matched_names: Vec<String> = Vec::new();
    // Always include tracked names from JSON as a fallback union.
    let state = load_firewall_state();
    for rec in &state.blocks {
        if !matched_names.contains(&rec.rule_name) {
            matched_names.push(rec.rule_name.clone());
        }
    }

    unsafe {
        let init_hr = CoInitializeEx(None, COINIT_MULTITHREADED);
        if let Ok(policy) =
            CoCreateInstance::<_, INetFwPolicy2>(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)
        {
            if let Ok(rules) = policy.Rules() {
                if let Ok(unk) = rules._NewEnum() {
                    if let Ok(enum_var) = unk.cast::<IEnumVARIANT>() {
                        loop {
                            let mut vars = [VARIANT::default()];
                            let mut fetched = 0u32;
                            if enum_var.Next(&mut vars, &mut fetched).is_err() || fetched == 0 {
                                break;
                            }
                            if let Ok(disp) = windows::Win32::System::Com::IDispatch::try_from(&vars[0]) {
                                if let Ok(rule) = disp.cast::<INetFwRule>() {
                                    let grp = rule.Grouping().map(|b| b.to_string()).unwrap_or_default();
                                    let name = rule.Name().map(|b| b.to_string()).unwrap_or_default();
                                    if (grp == FW_RULE_GROUP || name.starts_with("OVERSIGHT_BLOCK_"))
                                        && !name.is_empty()
                                        && !matched_names.contains(&name)
                                    {
                                        matched_names.push(name);
                                    }
                                }
                            }
                        }
                    }
                }
                for name in &matched_names {
                    let _ = rules.Remove(&BSTR::from(name.as_str()));
                }
            }
        }
        if init_hr.is_ok() {
            CoUninitialize();
        }
    }

    save_firewall_state(&FirewallStateFile::default());
    Ok(format!(
        "Purged {} temporary block rule(s) in '{FW_RULE_GROUP}'",
        matched_names.len()
    ))
}

#[cfg(not(target_os = "windows"))]
fn purge_firewall_group_elevated() -> Result<String, String> {
    Ok("Purged all temporary block rules".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anti_lockout_guard_rejects_protected_ranges_and_allows_public() {
        let protected = vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))];
        // Loopback
        assert!(validate_block_target(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), &[]).is_err());
        assert!(validate_block_target(IpAddr::V6(Ipv6Addr::LOCALHOST), &[]).is_err());
        // Link-local
        assert!(validate_block_target(IpAddr::V4(Ipv4Addr::new(169, 254, 10, 2)), &[]).is_err());
        assert!(validate_block_target("fe80::1".parse().unwrap(), &[]).is_err());
        // RFC1918
        assert!(validate_block_target(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), &[]).is_err());
        assert!(validate_block_target(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)), &[]).is_err());
        assert!(validate_block_target(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), &[]).is_err());
        // CGNAT / Tailscale
        assert!(validate_block_target(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)), &[]).is_err());
        assert!(validate_block_target(IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100)), &[]).is_err());
        // Protected DNS/Gateway IP
        assert!(validate_block_target(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), &protected).is_err());
        // Public threat IP passes
        assert!(validate_block_target(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)), &protected).is_ok());
        assert!(validate_block_target(IpAddr::V4(Ipv4Addr::new(185, 220, 101, 1)), &protected).is_ok());
    }

    #[test]
    fn block_request_message_uses_dynamic_duration() {
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
        assert_eq!(
            format_block_request_msg(ip, 60),
            "Requested elevated 60m Active Block for 198.51.100.42"
        );
        assert_eq!(
            format_block_request_msg(ip, 15),
            "Requested elevated 15m Active Block for 198.51.100.42"
        );
    }

    #[test]
    fn collect_protected_ips_succeeds_without_panicking() {
        let ips = collect_protected_ips();
        // Should return host/gateway/DNS entries on connected machines (never panic).
        let _ = ips.len();
    }
}
