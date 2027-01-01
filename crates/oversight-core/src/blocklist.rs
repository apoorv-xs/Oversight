//! Stage 1 IP/CIDR threat intelligence matcher (FireHOL netset format).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct V4Prefix {
    network: u32,
    mask: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct V6Prefix {
    network: u128,
    mask: u128,
}

/// In-memory Stage 1 IP/CIDR lookup supporting FireHOL `.netset` syntax.
#[derive(Debug, Clone, Default)]
pub struct Blocklist {
    v4_prefixes: Vec<V4Prefix>,
    v6_prefixes: Vec<V6Prefix>,
}

impl Blocklist {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse FireHOL `.netset` lines (ignores blank lines and `#` comments).
    pub fn from_netset(content: &str) -> Self {
        let mut bl = Self::new();
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            bl.insert_entry(line);
        }
        bl
    }

    /// Insert a single IP address or CIDR entry (e.g. `185.220.101.1` or `198.51.100.0/24`).
    pub fn insert_entry(&mut self, entry: &str) -> bool {
        let trimmed = entry.trim();
        if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
            let Ok(prefix_len) = prefix_part.parse::<u8>() else {
                return false;
            };
            match ip_part.parse::<IpAddr>() {
                Ok(IpAddr::V4(v4)) if prefix_len <= 32 => {
                    let mask = if prefix_len == 0 {
                        0u32
                    } else {
                        u32::MAX << (32 - prefix_len)
                    };
                    self.v4_prefixes.push(V4Prefix {
                        network: u32::from(v4) & mask,
                        mask,
                    });
                    true
                }
                Ok(IpAddr::V6(v6)) if prefix_len <= 128 => {
                    let mask = if prefix_len == 0 {
                        0u128
                    } else {
                        u128::MAX << (128 - prefix_len)
                    };
                    self.v6_prefixes.push(V6Prefix {
                        network: u128::from(v6) & mask,
                        mask,
                    });
                    true
                }
                _ => false,
            }
        } else {
            match trimmed.parse::<IpAddr>() {
                Ok(IpAddr::V4(v4)) => {
                    self.v4_prefixes.push(V4Prefix {
                        network: u32::from(v4),
                        mask: u32::MAX,
                    });
                    true
                }
                Ok(IpAddr::V6(v6)) => {
                    self.v6_prefixes.push(V6Prefix {
                        network: u128::from(v6),
                        mask: u128::MAX,
                    });
                    true
                }
                Err(_) => false,
            }
        }
    }

    pub fn len(&self) -> usize {
        self.v4_prefixes.len() + self.v6_prefixes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns true if the IP is a non-routable local/reserved address (bypasses bogon false positives).
    pub fn is_bypassed(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => is_v4_bypassed(v4),
            IpAddr::V6(v6) => is_v6_bypassed(v6),
        }
    }

    pub fn is_malicious(&self, ip: IpAddr) -> bool {
        if Self::is_bypassed(ip) {
            return false;
        }
        match ip {
            IpAddr::V4(v4) => {
                let raw = u32::from(v4);
                self.v4_prefixes.iter().any(|p| (raw & p.mask) == p.network)
            }
            IpAddr::V6(v6) => {
                let raw = u128::from(v6);
                self.v6_prefixes.iter().any(|p| (raw & p.mask) == p.network)
            }
        }
    }

    pub fn is_malicious_str(&self, ip: &str) -> bool {
        if ip.is_empty() || ip == "N/A" {
            return false;
        }
        match ip.parse::<IpAddr>() {
            Ok(addr) => self.is_malicious(addr),
            Err(_) => false,
        }
    }
}

fn is_v4_bypassed(ip: Ipv4Addr) -> bool {
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
}

fn is_v6_bypassed(ip: Ipv6Addr) -> bool {
    ip.is_loopback() || ip.is_multicast() || ip.is_unspecified()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firehol_stage1_matches_and_bypasses() {
        let sample = "\
# FireHOL Level 1 sample
185.220.101.1
198.51.100.0/24
192.168.0.0/16
";
        let bl = Blocklist::from_netset(sample);
        assert_eq!(bl.len(), 3);
        assert!(bl.is_malicious_str("185.220.101.1"));
        assert!(bl.is_malicious_str("198.51.100.42"));
        assert!(!bl.is_malicious_str("1.1.1.1"));
        // Private LAN addresses bypass bogon lists just like Python v1
        assert!(!bl.is_malicious_str("192.168.1.10"));
        assert!(!bl.is_malicious_str("127.0.0.1"));
    }
}
