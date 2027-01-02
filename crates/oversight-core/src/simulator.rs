//! Deterministic synthetic telemetry generator for Demo Mode and tests.

use std::net::{IpAddr, Ipv4Addr};

use crate::flow::{FlowKey, NUM_FEATURES};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowClass {
    NormalHttps,
    NormalDns,
    SynScan,
    IcmpFlood,
    PortSweep,
    P2pSync,
}

#[derive(Debug, Clone)]
pub struct SimulatedFlow {
    pub class: FlowClass,
    pub key: FlowKey,
    pub features: [f32; NUM_FEATURES],
}

/// Deterministic xorshift64-backed generator (no external RNG crate required).
#[derive(Debug, Clone)]
pub struct TrafficSimulator {
    state: u64,
    tick: u64,
}

impl Default for TrafficSimulator {
    fn default() -> Self {
        Self::new(0x0DEC_AF01_2027_0101)
    }
}

impl TrafficSimulator {
    pub fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 { 1 } else { seed },
            tick: 0,
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    fn next_f32(&mut self, min: f32, max: f32) -> f32 {
        let unit = ((self.next_u64() >> 40) as f32) / ((1u64 << 24) as f32);
        min + unit * (max - min)
    }

    pub fn next_flow(&mut self) -> SimulatedFlow {
        let class = match self.tick % 10 {
            0 | 1 | 2 | 3 => FlowClass::NormalHttps,
            4 | 5 => FlowClass::NormalDns,
            6 => FlowClass::SynScan,
            7 => FlowClass::IcmpFlood,
            8 => FlowClass::PortSweep,
            _ => FlowClass::P2pSync,
        };
        self.tick += 1;
        self.generate(class)
    }

    pub fn generate(&mut self, class: FlowClass) -> SimulatedFlow {
        let src_host = 2 + (self.next_u64() % 200) as u8;
        let sport = 40000 + (self.next_u64() % 20000) as u16;
        match class {
            FlowClass::NormalHttps => {
                let dur = self.next_f32(0.8, 2.6);
                let spkts = self.next_f32(8.0, 26.0);
                let dpkts = self.next_f32(7.0, 24.0);
                let sbytes = spkts * self.next_f32(130.0, 170.0);
                let dbytes = dpkts * self.next_f32(700.0, 1300.0);
                SimulatedFlow {
                    class,
                    key: FlowKey {
                        src: IpAddr::V4(Ipv4Addr::new(10, 0, 0, src_host)),
                        dst: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                        sport,
                        dport: 443,
                        proto: 6,
                    },
                    features: [
                        dur,
                        spkts,
                        dpkts,
                        sbytes,
                        dbytes,
                        (spkts + dpkts) / dur,
                        64.0,
                        57.0,
                        (sbytes * 8.0) / dur,
                        (dbytes * 8.0) / dur,
                        255.0,
                        255.0,
                        sbytes / spkts,
                        dbytes / dpkts,
                    ],
                }
            }
            FlowClass::NormalDns => {
                let dur = self.next_f32(0.02, 0.08);
                let sbytes = self.next_f32(70.0, 92.0);
                let dbytes = self.next_f32(128.0, 180.0);
                SimulatedFlow {
                    class,
                    key: FlowKey {
                        src: IpAddr::V4(Ipv4Addr::new(10, 0, 0, src_host)),
                        dst: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                        sport,
                        dport: 53,
                        proto: 17,
                    },
                    features: [
                        dur,
                        1.0,
                        1.0,
                        sbytes,
                        dbytes,
                        2.0 / dur,
                        64.0,
                        57.0,
                        (sbytes * 8.0) / dur,
                        (dbytes * 8.0) / dur,
                        0.0,
                        0.0,
                        sbytes,
                        dbytes,
                    ],
                }
            }
            FlowClass::SynScan => {
                let dport = 20 + (self.next_u64() % 1000) as u16;
                let spkts = self.next_f32(1.0, 5.0);
                let sbytes = spkts * 54.0;
                let dur = 0.001;
                SimulatedFlow {
                    class,
                    key: FlowKey {
                        src: IpAddr::V4(Ipv4Addr::new(10, 0, 0, src_host)),
                        dst: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 45)),
                        sport,
                        dport,
                        proto: 6,
                    },
                    features: [
                        dur,
                        spkts,
                        0.0,
                        sbytes,
                        0.0,
                        spkts / dur,
                        48.0,
                        0.0,
                        (sbytes * 8.0) / dur,
                        0.0,
                        1024.0,
                        0.0,
                        54.0,
                        0.0,
                    ],
                }
            }
            FlowClass::IcmpFlood => {
                let dur = self.next_f32(0.01, 0.04);
                let spkts = self.next_f32(200.0, 600.0);
                let sbytes = spkts * 98.0;
                SimulatedFlow {
                    class,
                    key: FlowKey {
                        src: IpAddr::V4(Ipv4Addr::new(10, 0, 0, src_host)),
                        dst: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 113)),
                        sport: 0,
                        dport: 0,
                        proto: 1,
                    },
                    features: [
                        dur,
                        spkts,
                        0.0,
                        sbytes,
                        0.0,
                        spkts / dur,
                        255.0,
                        0.0,
                        (sbytes * 8.0) / dur,
                        0.0,
                        0.0,
                        0.0,
                        98.0,
                        0.0,
                    ],
                }
            }
            FlowClass::PortSweep => {
                let dport = 1000 + (self.next_u64() % 5000) as u16;
                let dur = 0.004;
                let spkts = self.next_f32(4.0, 12.0);
                let sbytes = spkts * 54.0;
                SimulatedFlow {
                    class,
                    key: FlowKey {
                        src: IpAddr::V4(Ipv4Addr::new(10, 0, 0, src_host)),
                        dst: IpAddr::V4(Ipv4Addr::new(185, 220, 101, 1)),
                        sport,
                        dport,
                        proto: 6,
                    },
                    features: [
                        dur,
                        spkts,
                        1.0,
                        sbytes,
                        54.0,
                        (spkts + 1.0) / dur,
                        62.0,
                        64.0,
                        (sbytes * 8.0) / dur,
                        (54.0 * 8.0) / dur,
                        1024.0,
                        0.0,
                        54.0,
                        54.0,
                    ],
                }
            }
            FlowClass::P2pSync => {
                let dur = self.next_f32(3.0, 5.0);
                let spkts = self.next_f32(500.0, 900.0);
                let dpkts = self.next_f32(480.0, 880.0);
                let sbytes = spkts * 1400.0;
                let dbytes = dpkts * 1380.0;
                SimulatedFlow {
                    class,
                    key: FlowKey {
                        src: IpAddr::V4(Ipv4Addr::new(10, 0, 0, src_host)),
                        dst: IpAddr::V4(Ipv4Addr::new(172, 16, 0, 55)),
                        sport: 6881,
                        dport: 51413,
                        proto: 6,
                    },
                    features: [
                        dur,
                        spkts,
                        dpkts,
                        sbytes,
                        dbytes,
                        (spkts + dpkts) / dur,
                        64.0,
                        61.0,
                        (sbytes * 8.0) / dur,
                        (dbytes * 8.0) / dur,
                        65535.0,
                        65535.0,
                        1400.0,
                        1380.0,
                    ],
                }
            }
        }
    }
}
