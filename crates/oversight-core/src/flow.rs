//! Zero-allocation Ethernet/IP/TCP/UDP packet parsing via etherparse and
//! bidirectional 5-tuple flow aggregation matching Python OVERSIGHT v1.

use std::collections::HashMap;
use std::net::IpAddr;

use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use serde::{Deserialize, Serialize};

pub const NUM_FEATURES: usize = 14;

/// Exact feature order matching Python v1 `LIVE_FEATURES`.
pub const LIVE_FEATURES: [&str; NUM_FEATURES] = [
    "dur", "spkts", "dpkts", "sbytes", "dbytes", "rate", "sttl", "dttl", "sload", "dload", "swin",
    "dwin", "smean", "dmean",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FlowKey {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub sport: u16,
    pub dport: u16,
    pub proto: u8,
}

impl FlowKey {
    pub fn reverse(&self) -> Self {
        Self {
            src: self.dst,
            dst: self.src,
            sport: self.dport,
            dport: self.sport,
            proto: self.proto,
        }
    }
}

/// Extracted packet header metadata parsed without heap allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedPacket {
    pub key: FlowKey,
    pub size: usize,
    pub ttl: u8,
    pub window: u16,
}

/// Parse a raw Ethernet frame into a 5-tuple flow descriptor without allocating.
pub fn parse_ethernet_frame(frame: &[u8]) -> Option<ParsedPacket> {
    let sliced = SlicedPacket::from_ethernet(frame).ok()?;
    let (src, dst, proto, ttl) = match sliced.net? {
        NetSlice::Ipv4(v4) => {
            let hdr = v4.header();
            (
                IpAddr::V4(hdr.source_addr()),
                IpAddr::V4(hdr.destination_addr()),
                hdr.protocol().0,
                hdr.ttl(),
            )
        }
        NetSlice::Ipv6(v6) => {
            let hdr = v6.header();
            (
                IpAddr::V6(hdr.source_addr()),
                IpAddr::V6(hdr.destination_addr()),
                hdr.next_header().0,
                hdr.hop_limit(),
            )
        }
        NetSlice::Arp(_) => return None,
    };

    let (sport, dport, window) = match sliced.transport {
        Some(TransportSlice::Tcp(tcp)) => {
            (tcp.source_port(), tcp.destination_port(), tcp.window_size())
        }
        Some(TransportSlice::Udp(udp)) => (udp.source_port(), udp.destination_port(), 0),
        _ => (0, 0, 0),
    };

    Some(ParsedPacket {
        key: FlowKey {
            src,
            dst,
            sport,
            dport,
            proto,
        },
        size: frame.len(),
        ttl,
        window,
    })
}

#[derive(Debug, Clone, Copy)]
struct ActiveFlow {
    start_time_s: f64,
    last_seen_s: f64,
    spkts: u64,
    dpkts: u64,
    sbytes: u64,
    dbytes: u64,
    sttl: u8,
    dttl: u8,
    swin: u16,
    dwin: u16,
}

/// Completed flow record with exact 14-feature vector ordered as `LIVE_FEATURES`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowRecord {
    pub key: FlowKey,
    pub features: [f32; NUM_FEATURES],
}

/// Bidirectional 5-tuple flow tracker with configurable expiration timeout.
#[derive(Debug, Clone)]
pub struct FlowManager {
    flows: HashMap<FlowKey, ActiveFlow>,
    timeout_s: f64,
}

impl Default for FlowManager {
    fn default() -> Self {
        Self::new(5.0)
    }
}

impl FlowManager {
    pub fn new(timeout_s: f64) -> Self {
        Self {
            flows: HashMap::new(),
            timeout_s,
        }
    }

    pub fn active_count(&self) -> usize {
        self.flows.len()
    }

    /// Parse and ingest a raw Ethernet frame at timestamp `now_s` (seconds).
    pub fn ingest_ethernet(&mut self, frame: &[u8], now_s: f64) -> Option<FlowKey> {
        let pkt = parse_ethernet_frame(frame)?;
        Some(self.update_packet(pkt, now_s))
    }

    /// Update bidirectional flow table using a parsed packet descriptor.
    pub fn update_packet(&mut self, pkt: ParsedPacket, now_s: f64) -> FlowKey {
        let rev = pkt.key.reverse();
        if let Some(flow) = self.flows.get_mut(&pkt.key) {
            flow.last_seen_s = now_s;
            flow.spkts += 1;
            flow.sbytes += pkt.size as u64;
            flow.sttl = pkt.ttl;
            if pkt.window != 0 {
                flow.swin = pkt.window;
            }
            pkt.key
        } else if let Some(flow) = self.flows.get_mut(&rev) {
            flow.last_seen_s = now_s;
            flow.dpkts += 1;
            flow.dbytes += pkt.size as u64;
            flow.dttl = pkt.ttl;
            if pkt.window != 0 {
                flow.dwin = pkt.window;
            }
            rev
        } else {
            self.flows.insert(
                pkt.key,
                ActiveFlow {
                    start_time_s: now_s,
                    last_seen_s: now_s,
                    spkts: 1,
                    dpkts: 0,
                    sbytes: pkt.size as u64,
                    dbytes: 0,
                    sttl: pkt.ttl,
                    dttl: 0,
                    swin: pkt.window,
                    dwin: 0,
                },
            );
            pkt.key
        }
    }

    /// Pop and finalize all flows idle longer than `timeout_s`.
    pub fn drain_expired(&mut self, now_s: f64) -> Vec<FlowRecord> {
        let expired_keys: Vec<FlowKey> = self
            .flows
            .iter()
            .filter_map(|(k, v)| {
                if (now_s - v.last_seen_s) > self.timeout_s {
                    Some(*k)
                } else {
                    None
                }
            })
            .collect();

        let mut out = Vec::with_capacity(expired_keys.len());
        for key in expired_keys {
            if let Some(f) = self.flows.remove(&key) {
                let raw_dur = f.last_seen_s - f.start_time_s;
                let dur = if raw_dur <= 0.0 { 0.001 } else { raw_dur };
                let total_pkts = (f.spkts + f.dpkts) as f64;
                let smean = if f.spkts > 0 {
                    f.sbytes as f64 / f.spkts as f64
                } else {
                    0.0
                };
                let dmean = if f.dpkts > 0 {
                    f.dbytes as f64 / f.dpkts as f64
                } else {
                    0.0
                };

                out.push(FlowRecord {
                    key,
                    features: [
                        dur as f32,
                        f.spkts as f32,
                        f.dpkts as f32,
                        f.sbytes as f32,
                        f.dbytes as f32,
                        (total_pkts / dur) as f32,
                        f.sttl as f32,
                        f.dttl as f32,
                        ((f.sbytes as f64 * 8.0) / dur) as f32,
                        ((f.dbytes as f64 * 8.0) / dur) as f32,
                        f.swin as f32,
                        f.dwin as f32,
                        smean as f32,
                        dmean as f32,
                    ],
                });
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::PacketBuilder;

    #[test]
    fn parses_ethernet_ipv4_tcp_and_udp_bidirectional_flows() {
        let mut mgr = FlowManager::new(5.0);

        let mut tcp_req = Vec::new();
        PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1])
            .ipv4([10, 0, 0, 2], [93, 184, 216, 34], 64)
            .tcp(52341, 443, 100, 16384)
            .syn()
            .write(&mut tcp_req, b"hello")
            .unwrap();

        let mut tcp_res = Vec::new();
        PacketBuilder::ethernet2([6, 5, 4, 3, 2, 1], [1, 2, 3, 4, 5, 6])
            .ipv4([93, 184, 216, 34], [10, 0, 0, 2], 57)
            .tcp(443, 52341, 200, 8192)
            .ack(101)
            .write(&mut tcp_res, b"world!")
            .unwrap();

        let mut udp_pkt = Vec::new();
        PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1])
            .ipv4([10, 0, 0, 2], [8, 8, 8, 8], 64)
            .udp(53000, 53)
            .write(&mut udp_pkt, b"dnsquery")
            .unwrap();

        let k1 = mgr.ingest_ethernet(&tcp_req, 1.0).unwrap();
        let k2 = mgr.ingest_ethernet(&tcp_res, 2.0).unwrap();
        assert_eq!(k1, k2);
        let k3 = mgr.ingest_ethernet(&udp_pkt, 2.5).unwrap();
        assert_ne!(k1, k3);
        assert_eq!(mgr.active_count(), 2);

        let expired = mgr.drain_expired(10.0);
        assert_eq!(expired.len(), 2);
        let tcp_flow = expired.iter().find(|r| r.key.proto == 6).unwrap();
        assert_eq!(tcp_flow.features[0], 1.0); // dur = 2.0 - 1.0
        assert_eq!(tcp_flow.features[1], 1.0); // spkts
        assert_eq!(tcp_flow.features[2], 1.0); // dpkts
        assert_eq!(tcp_flow.features[6], 64.0); // sttl
        assert_eq!(tcp_flow.features[7], 57.0); // dttl
        assert_eq!(tcp_flow.features[10], 16384.0); // swin
        assert_eq!(tcp_flow.features[11], 8192.0); // dwin
    }

    #[test]
    fn parses_ethernet_ipv6_tcp_flow() {
        let mut frame = Vec::new();
        PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1])
            .ipv6(
                "2409:4073::1".parse::<std::net::Ipv6Addr>().unwrap().octets(),
                "2001:4860:4860::8888".parse::<std::net::Ipv6Addr>().unwrap().octets(),
                64,
            )
            .tcp(52123, 443, 1, 64240)
            .write(&mut frame, b"hi")
            .unwrap();

        let pkt = parse_ethernet_frame(&frame).expect("IPv6 TCP frame must parse");
        assert_eq!(pkt.key.proto, 6);
        assert_eq!(pkt.key.sport, 52123);
        assert_eq!(pkt.key.dport, 443);
        assert_eq!(pkt.ttl, 64);
        assert!(pkt.key.src.is_ipv6() && pkt.key.dst.is_ipv6());
    }
}
