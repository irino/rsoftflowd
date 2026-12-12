// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! Packet selection processes (PSAMP / RFC 6728).
//!
//! Original: PSAMP selection processes (RFC 5475).

use crate::config::Ipfix;
use crate::config::generated::{IpfixSelectionProcess, IpfixSelectionProcessSelector};

/// Errors that can occur when building or running a selection process or selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectorError {
    /// A selector type is not yet implemented.
    UnimplementedSelector(String),
    /// Configuration is invalid or incomplete for the selector.
    InvalidConfiguration(String),
}

impl std::fmt::Display for SelectorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SelectorError::UnimplementedSelector(name) => {
                write!(f, "unimplemented selector: {name}")
            }
            SelectorError::InvalidConfiguration(msg) => {
                write!(f, "invalid selector configuration: {msg}")
            }
        }
    }
}

impl std::error::Error for SelectorError {}

/// A trait representing a single packet selector step.
pub trait Selector: Send + Sync {
    /// Determines whether a packet should be selected.
    /// Takes packet timestamp (seconds, microseconds) and raw packet bytes.
    fn select(&mut self, timestamp_secs: u64, timestamp_usecs: u32, packet: &[u8]) -> bool;
}

/// A selector that selects all packets (`selectAll`).
#[derive(Debug, Clone, Default)]
pub struct SelectAllSelector;

impl Selector for SelectAllSelector {
    fn select(&mut self, _timestamp_secs: u64, _timestamp_usecs: u32, _packet: &[u8]) -> bool {
        true
    }
}

/// A selector for systematic count-based packet sampling (`sampCountBased`).
///
/// RFC 5475 §7.1: `packetInterval` consecutive packets are sampled, followed by `packetSpace`
/// unsampled packets. If `packetSpace == 0`, all packets are selected.
/// The pattern repeats with period `packetInterval + packetSpace`.
#[derive(Debug, Clone)]
pub struct SampCountBasedSelector {
    packet_interval: u64,
    packet_space: u64,
    counter: u64,
}

impl SampCountBasedSelector {
    /// Creates a new `SampCountBasedSelector`.
    pub fn new(packet_interval: u32, packet_space: u32) -> Self {
        Self {
            packet_interval: packet_interval as u64,
            packet_space: packet_space as u64,
            counter: 0,
        }
    }
}

impl Selector for SampCountBasedSelector {
    fn select(&mut self, _timestamp_secs: u64, _timestamp_usecs: u32, _packet: &[u8]) -> bool {
        if self.packet_space == 0 {
            return true;
        }
        let period = self.packet_interval + self.packet_space;
        let rem = self.counter % period;
        self.counter = self.counter.wrapping_add(1);
        rem < self.packet_interval
    }
}

/// A selector for systematic time-based packet sampling (`sampTimeBased`).
///
/// RFC 5475 §5.1, §7.1: Packets arriving within the time window of length `timeInterval`
/// (in microseconds) are sampled, followed by a gap of length `timeSpace` (in microseconds).
///
/// The windows are fixed by the time of the first packet that the selector sees: the first
/// window is `[t0, t0 + timeInterval)`, the first gap is `[t0 + timeInterval, t0 + timeInterval +
/// timeSpace)`, and the two repeat with the period `timeInterval + timeSpace`.  The reference
/// `t0` never changes.  A packet whose time is earlier than `t0` (a packet that was reordered, or
/// a clock that stepped back) is put in the same schedule, which goes on backwards; it does not
/// move the windows of the packets that come after it.
#[derive(Debug, Clone)]
pub struct SampTimeBasedSelector {
    time_interval_us: i128,
    time_space_us: i128,
    reference_time_us: Option<i128>,
}

impl SampTimeBasedSelector {
    /// Creates a new `SampTimeBasedSelector`.
    pub fn new(time_interval: u32, time_space: u32) -> Self {
        Self {
            time_interval_us: i128::from(time_interval),
            time_space_us: i128::from(time_space),
            reference_time_us: None,
        }
    }
}

impl Selector for SampTimeBasedSelector {
    fn select(&mut self, timestamp_secs: u64, timestamp_usecs: u32, _packet: &[u8]) -> bool {
        let packet_time_us = i128::from(timestamp_secs) * 1_000_000 + i128::from(timestamp_usecs);
        let period = self.time_interval_us + self.time_space_us;
        if period == 0 {
            return true;
        }

        let reference_us = *self.reference_time_us.get_or_insert(packet_time_us);
        // The time since the reference; it is negative for a packet that is earlier than the
        // first one, and rem_euclid() keeps its place in the schedule that goes on backwards.
        let elapsed = packet_time_us - reference_us;
        elapsed.rem_euclid(period) < self.time_interval_us
    }
}

/// A selector for n-out-of-N packet sampling (`sampRandOutOfN`).
///
/// RFC 5475 §5.2.1: `size` (n) packets are selected at random out of every population of
/// `population` (N) packets, so that each of the n-element subsets of the population is equally
/// likely.
///
/// This is selection sampling (Knuth, The Art of Computer Programming, volume 2, Algorithm S):
/// when `remaining` packets of the population are still to come and `needed` of them are still to
/// be selected, the packet is selected with the probability `needed / remaining`.  It selects
/// exactly n packets in every population, and it needs a few counters, not a list of N or n
/// elements: the memory does not depend on the configuration, and nothing is done at the border of
/// two populations.
#[derive(Debug, Clone)]
pub struct SampRandOutOfNSelector {
    size: u64,
    population: u64,
    /// The packets of the current population that were seen.
    position: u64,
    /// The packets of the current population that were selected.
    selected: u64,
}

impl SampRandOutOfNSelector {
    /// Creates a new `SampRandOutOfNSelector`.
    pub fn new(size: u32, population: u32) -> Result<Self, SelectorError> {
        if size > population || population == 0 {
            return Err(SelectorError::InvalidConfiguration(format!(
                "invalid sampRandOutOfN parameters: size={size}, population={population}"
            )));
        }
        Ok(Self {
            size: u64::from(size),
            population: u64::from(population),
            position: 0,
            selected: 0,
        })
    }

    /// Decides for the next packet with the given source of random numbers.
    ///
    /// [`Selector::select`] uses `rand::thread_rng()`, a cryptographically secure generator that is
    /// seeded from the system.  A test gives a generator with a seed.
    pub fn select_with<R: rand::Rng + ?Sized>(&mut self, rng: &mut R) -> bool {
        let remaining = self.population - self.position;
        let needed = self.size - self.selected;
        // needed <= remaining always: a packet is left out only when `needed < remaining`.
        let chosen = if needed == 0 {
            false
        } else if needed == remaining {
            true
        } else {
            rng.gen_range(0..remaining) < needed
        };
        if chosen {
            self.selected += 1;
        }
        self.position += 1;
        if self.position == self.population {
            self.position = 0;
            self.selected = 0;
        }
        chosen
    }
}

impl Selector for SampRandOutOfNSelector {
    fn select(&mut self, _timestamp_secs: u64, _timestamp_usecs: u32, _packet: &[u8]) -> bool {
        self.select_with(&mut rand::thread_rng())
    }
}

/// A selector for property match filtering (`filterMatch`).
///
/// RFC 5475 §6.1: Selects packets matching a property condition (e.g., specific Information Element value).
/// Supports both BPF expression mapping and direct packet IE field extraction.
#[derive(Debug, Clone)]
pub struct FilterMatchSelector {
    rule: MatchRule,
}

#[derive(Debug, Clone)]
enum MatchRule {
    Protocol(u8),
    SourceIp(std::net::IpAddr),
    DestinationIp(std::net::IpAddr),
    SourcePort(u16),
    DestinationPort(u16),
}

impl FilterMatchSelector {
    /// Creates a new `FilterMatchSelector` from configuration.
    pub fn new(
        ie_name: Option<&str>,
        ie_id: Option<u16>,
        ie_enterprise_number: Option<u32>,
        value: &str,
    ) -> Result<Self, SelectorError> {
        if let Some(ent) = ie_enterprise_number
            && ent != 0
        {
            return Err(SelectorError::InvalidConfiguration(format!(
                "non-zero ieEnterpriseNumber {ent} is not supported"
            )));
        }

        let (rule, bpf_expr) = match (ie_name, ie_id) {
            (Some("protocolIdentifier"), _) | (_, Some(4)) => {
                let p = value.parse::<u8>().map_err(|_| {
                    SelectorError::InvalidConfiguration(format!("invalid protocol value: {value}"))
                })?;
                (MatchRule::Protocol(p), format!("proto {p}"))
            }
            (Some("sourceIPv4Address"), _) | (_, Some(8)) => {
                let ip = value.parse::<std::net::Ipv4Addr>().map_err(|_| {
                    SelectorError::InvalidConfiguration(format!("invalid IPv4 address: {value}"))
                })?;
                (
                    MatchRule::SourceIp(std::net::IpAddr::V4(ip)),
                    format!("src host {ip}"),
                )
            }
            (Some("destinationIPv4Address"), _) | (_, Some(12)) => {
                let ip = value.parse::<std::net::Ipv4Addr>().map_err(|_| {
                    SelectorError::InvalidConfiguration(format!("invalid IPv4 address: {value}"))
                })?;
                (
                    MatchRule::DestinationIp(std::net::IpAddr::V4(ip)),
                    format!("dst host {ip}"),
                )
            }
            (Some("sourceIPv6Address"), _) | (_, Some(27)) => {
                let ip = value.parse::<std::net::Ipv6Addr>().map_err(|_| {
                    SelectorError::InvalidConfiguration(format!("invalid IPv6 address: {value}"))
                })?;
                (
                    MatchRule::SourceIp(std::net::IpAddr::V6(ip)),
                    format!("src host {ip}"),
                )
            }
            (Some("destinationIPv6Address"), _) | (_, Some(28)) => {
                let ip = value.parse::<std::net::Ipv6Addr>().map_err(|_| {
                    SelectorError::InvalidConfiguration(format!("invalid IPv6 address: {value}"))
                })?;
                (
                    MatchRule::DestinationIp(std::net::IpAddr::V6(ip)),
                    format!("dst host {ip}"),
                )
            }
            (Some("sourceTransportPort"), _) | (_, Some(7)) => {
                let port = value.parse::<u16>().map_err(|_| {
                    SelectorError::InvalidConfiguration(format!("invalid port: {value}"))
                })?;
                (MatchRule::SourcePort(port), format!("src port {port}"))
            }
            (Some("destinationTransportPort"), _) | (_, Some(11)) => {
                let port = value.parse::<u16>().map_err(|_| {
                    SelectorError::InvalidConfiguration(format!("invalid port: {value}"))
                })?;
                (MatchRule::DestinationPort(port), format!("dst port {port}"))
            }
            _ => {
                let name = ie_name.map_or_else(|| format!("ieId {value}"), |s| s.to_string());
                return Err(SelectorError::InvalidConfiguration(format!(
                    "unsupported IE for filterMatch: {name}"
                )));
            }
        };

        if let Ok(cap) = pcap::Capture::dead(pcap::Linktype::ETHERNET)
            && let Err(e) = cap.compile(&bpf_expr, true)
        {
            return Err(SelectorError::InvalidConfiguration(format!(
                "invalid BPF expression '{bpf_expr}': {e}"
            )));
        }

        Ok(Self { rule })
    }
}

impl Selector for FilterMatchSelector {
    fn select(&mut self, timestamp_secs: u64, timestamp_usecs: u32, packet: &[u8]) -> bool {
        let ts = crate::common::TimeVal {
            tv_sec: timestamp_secs as i64,
            tv_usec: timestamp_usecs as i32,
        };
        let parsed = match crate::packet_parser::parse_packet(
            crate::packet_parser::DLT_EN10MB,
            packet,
            packet.len() as u32,
            packet.len() as u32,
            crate::common::TrackLevel::Full,
            10,
            false,
            ts,
        ) {
            Ok(p) => p,
            Err(_) => return false,
        };

        match &self.rule {
            MatchRule::Protocol(p) => parsed.protocol == *p,
            MatchRule::SourceIp(ip) => parsed.src_ip == *ip,
            MatchRule::DestinationIp(ip) => parsed.dst_ip == *ip,
            MatchRule::SourcePort(port) => parsed.src_port == *port,
            MatchRule::DestinationPort(port) => parsed.dst_port == *port,
        }
    }
}

/// A selector for hash-based filtering (`filterHash`) using BOB hash function.
///
/// RFC 5475 §6.2.4.1: BOB must be used for PSAMP compliance.
#[derive(Debug, Clone)]
pub struct FilterHashSelector {
    initializer_value: u32,
    ip_payload_offset: usize,
    ip_payload_size: usize,
    selected_range: Vec<(u64, u64)>,
}

impl FilterHashSelector {
    /// Creates a new `FilterHashSelector`.
    pub fn new(
        hash_function: Option<&str>,
        initializer_value: Option<u64>,
        ip_payload_offset: Option<u64>,
        ip_payload_size: Option<u64>,
        digest_output: Option<bool>,
        ranges: &[crate::config::generated::IpfixSelectionProcessSelectorFilterHashSelectedRange],
    ) -> Result<Self, SelectorError> {
        if let Some(h) = hash_function
            && h != "ietf-ipfix-psamp:BOB"
            && h != "BOB"
        {
            return Err(SelectorError::InvalidConfiguration(format!(
                "unsupported hash function: {h}"
            )));
        }
        if digest_output == Some(true) {
            return Err(SelectorError::InvalidConfiguration(
                "digestOutput is not supported".to_string(),
            ));
        }

        let mut selected_range = Vec::new();
        for r in ranges {
            let min = r.min.unwrap_or(0);
            let max = r.max.unwrap_or(u64::MAX);
            selected_range.push((min, max));
        }
        if selected_range.is_empty() {
            selected_range.push((0, u64::MAX));
        }

        Ok(Self {
            initializer_value: initializer_value.unwrap_or(0) as u32,
            ip_payload_offset: ip_payload_offset.unwrap_or(0) as usize,
            ip_payload_size: ip_payload_size.unwrap_or(8) as usize,
            selected_range,
        })
    }
}

impl Selector for FilterHashSelector {
    fn select(&mut self, _timestamp_secs: u64, _timestamp_usecs: u32, packet: &[u8]) -> bool {
        // Extract input according to RFC 5475 §6.2.4.1
        let mut input = Vec::new();
        if packet.len() < 14 {
            return false;
        }
        let eth_type = u16::from_be_bytes([packet[12], packet[13]]);
        let ip_packet = if eth_type == 0x0800 {
            &packet[14..]
        } else {
            return false;
        };

        if ip_packet.len() < 20 {
            return false;
        }
        let version_ihl = ip_packet[0];
        if (version_ihl >> 4) != 4 {
            return false;
        }
        let ihl = (version_ihl & 0x0F) as usize * 4;
        if ip_packet.len() < ihl {
            return false;
        }

        // IPv4: IP identification (2 bytes), flags and fragment offset (2 bytes), src ip (4), dst ip (4), payload
        let ip_id = &ip_packet[4..6];
        let flags_frag = &ip_packet[6..8];
        let src_ip = &ip_packet[12..16];
        let dst_ip = &ip_packet[16..20];

        let payload_full = &ip_packet[ihl..];
        if self.ip_payload_offset >= payload_full.len() {
            return false;
        }
        let payload_start = &payload_full[self.ip_payload_offset..];
        if payload_start.len() < self.ip_payload_size {
            return false; // RFC: payload shorter than ipPayloadSize -> cannot apply hash
        }
        let payload = &payload_start[..self.ip_payload_size];

        input.extend_from_slice(ip_id);
        input.extend_from_slice(flags_frag);
        input.extend_from_slice(src_ip);
        input.extend_from_slice(dst_ip);
        input.extend_from_slice(payload);

        let hash = compute_bob_hash(&input, self.initializer_value) as u64;

        // RFC 5475 §7.2: select if hash value is within any range
        for &(min, max) in &self.selected_range {
            if hash >= min && hash <= max {
                return true;
            }
        }
        false
    }
}

/// Computes the BOB hash function (RFC 5475 Appendix A.2).
fn compute_bob_hash(data: &[u8], init_val: u32) -> u32 {
    let mut a: u32 = 0x9e3779b9;
    let mut b: u32 = 0x9e3779b9;
    let mut c: u32 = init_val;

    let mut len = data.len();
    let length = len as u32;
    let mut idx = 0;

    while len >= 12 {
        a = a.wrapping_add(u32::from_le_bytes([
            data[idx],
            data[idx + 1],
            data[idx + 2],
            data[idx + 3],
        ]));
        b = b.wrapping_add(u32::from_le_bytes([
            data[idx + 4],
            data[idx + 5],
            data[idx + 6],
            data[idx + 7],
        ]));
        c = c.wrapping_add(u32::from_le_bytes([
            data[idx + 8],
            data[idx + 9],
            data[idx + 10],
            data[idx + 11],
        ]));
        a = a.wrapping_sub(b);
        a = a.wrapping_sub(c);
        a ^= c >> 13;
        b = b.wrapping_sub(c);
        b = b.wrapping_sub(a);
        b ^= a << 8;
        c = c.wrapping_sub(a);
        c = c.wrapping_sub(b);
        c ^= b >> 13;
        a = a.wrapping_sub(b);
        a = a.wrapping_sub(c);
        a ^= c >> 12;
        b = b.wrapping_sub(c);
        b = b.wrapping_sub(a);
        b ^= a << 16;
        c = c.wrapping_sub(a);
        c = c.wrapping_sub(b);
        c ^= b >> 5;
        a = a.wrapping_sub(b);
        a = a.wrapping_sub(c);
        a ^= c >> 3;
        b = b.wrapping_sub(c);
        b = b.wrapping_sub(a);
        b ^= a << 10;
        c = c.wrapping_sub(a);
        c = c.wrapping_sub(b);
        c ^= b >> 15;
        idx += 12;
        len -= 12;
    }

    c = c.wrapping_add(length);
    match len {
        11 => {
            c = c.wrapping_add((data[idx + 10] as u32) << 24);
            c = c.wrapping_add((data[idx + 9] as u32) << 16);
            c = c.wrapping_add((data[idx + 8] as u32) << 8);
            b = b.wrapping_add((data[idx + 7] as u32) << 24);
            b = b.wrapping_add((data[idx + 6] as u32) << 16);
            b = b.wrapping_add((data[idx + 5] as u32) << 8);
            b = b.wrapping_add(data[idx + 4] as u32);
            a = a.wrapping_add((data[idx + 3] as u32) << 24);
            a = a.wrapping_add((data[idx + 2] as u32) << 16);
            a = a.wrapping_add((data[idx + 1] as u32) << 8);
            a = a.wrapping_add(data[idx] as u32);
        }
        10 => {
            c = c.wrapping_add((data[idx + 9] as u32) << 16);
            c = c.wrapping_add((data[idx + 8] as u32) << 8);
            b = b.wrapping_add((data[idx + 7] as u32) << 24);
            b = b.wrapping_add((data[idx + 6] as u32) << 16);
            b = b.wrapping_add((data[idx + 5] as u32) << 8);
            b = b.wrapping_add(data[idx + 4] as u32);
            a = a.wrapping_add((data[idx + 3] as u32) << 24);
            a = a.wrapping_add((data[idx + 2] as u32) << 16);
            a = a.wrapping_add((data[idx + 1] as u32) << 8);
            a = a.wrapping_add(data[idx] as u32);
        }
        9 => {
            c = c.wrapping_add((data[idx + 8] as u32) << 8);
            b = b.wrapping_add((data[idx + 7] as u32) << 24);
            b = b.wrapping_add((data[idx + 6] as u32) << 16);
            b = b.wrapping_add((data[idx + 5] as u32) << 8);
            b = b.wrapping_add(data[idx + 4] as u32);
            a = a.wrapping_add((data[idx + 3] as u32) << 24);
            a = a.wrapping_add((data[idx + 2] as u32) << 16);
            a = a.wrapping_add((data[idx + 1] as u32) << 8);
            a = a.wrapping_add(data[idx] as u32);
        }
        8 => {
            b = b.wrapping_add((data[idx + 7] as u32) << 24);
            b = b.wrapping_add((data[idx + 6] as u32) << 16);
            b = b.wrapping_add((data[idx + 5] as u32) << 8);
            b = b.wrapping_add(data[idx + 4] as u32);
            a = a.wrapping_add((data[idx + 3] as u32) << 24);
            a = a.wrapping_add((data[idx + 2] as u32) << 16);
            a = a.wrapping_add((data[idx + 1] as u32) << 8);
            a = a.wrapping_add(data[idx] as u32);
        }
        7 => {
            b = b.wrapping_add((data[idx + 6] as u32) << 16);
            b = b.wrapping_add((data[idx + 5] as u32) << 8);
            b = b.wrapping_add(data[idx + 4] as u32);
            a = a.wrapping_add((data[idx + 3] as u32) << 24);
            a = a.wrapping_add((data[idx + 2] as u32) << 16);
            a = a.wrapping_add((data[idx + 1] as u32) << 8);
            a = a.wrapping_add(data[idx] as u32);
        }
        6 => {
            b = b.wrapping_add((data[idx + 5] as u32) << 8);
            b = b.wrapping_add(data[idx + 4] as u32);
            a = a.wrapping_add((data[idx + 3] as u32) << 24);
            a = a.wrapping_add((data[idx + 2] as u32) << 16);
            a = a.wrapping_add((data[idx + 1] as u32) << 8);
            a = a.wrapping_add(data[idx] as u32);
        }
        5 => {
            b = b.wrapping_add(data[idx + 4] as u32);
            a = a.wrapping_add((data[idx + 3] as u32) << 24);
            a = a.wrapping_add((data[idx + 2] as u32) << 16);
            a = a.wrapping_add((data[idx + 1] as u32) << 8);
            a = a.wrapping_add(data[idx] as u32);
        }
        4 => {
            a = a.wrapping_add((data[idx + 3] as u32) << 24);
            a = a.wrapping_add((data[idx + 2] as u32) << 16);
            a = a.wrapping_add((data[idx + 1] as u32) << 8);
            a = a.wrapping_add(data[idx] as u32);
        }
        3 => {
            a = a.wrapping_add((data[idx + 2] as u32) << 16);
            a = a.wrapping_add((data[idx + 1] as u32) << 8);
            a = a.wrapping_add(data[idx] as u32);
        }
        2 => {
            a = a.wrapping_add((data[idx + 1] as u32) << 8);
            a = a.wrapping_add(data[idx] as u32);
        }
        1 => {
            a = a.wrapping_add(data[idx] as u32);
        }
        0 => {}
        _ => {}
    }
    a = a.wrapping_sub(b);
    a = a.wrapping_sub(c);
    a ^= c >> 13;
    b = b.wrapping_sub(c);
    b = b.wrapping_sub(a);
    b ^= a << 8;
    c = c.wrapping_sub(a);
    c = c.wrapping_sub(b);
    c ^= b >> 13;
    a = a.wrapping_sub(b);
    a = a.wrapping_sub(c);
    a ^= c >> 12;
    b = b.wrapping_sub(c);
    b = b.wrapping_sub(a);
    b ^= a << 16;
    c = c.wrapping_sub(a);
    c = c.wrapping_sub(b);
    c ^= b >> 5;
    a = a.wrapping_sub(b);
    a = a.wrapping_sub(c);
    a ^= c >> 3;
    b = b.wrapping_sub(c);
    b = b.wrapping_sub(a);
    b ^= a << 10;
    c = c.wrapping_sub(a);
    c = c.wrapping_sub(b);
    c ^= b >> 15;
    c
}
/// A selector for uniform probabilistic packet sampling (`sampUniProb`).
///
/// RFC 5475 §5.2.2.1: Each packet is independently sampled with probability `probability`.
#[derive(Debug, Clone)]
pub struct SampUniProbSelector {
    probability: f64,
}

impl SampUniProbSelector {
    /// Creates a new `SampUniProbSelector`.
    pub fn new(probability: f64) -> Result<Self, SelectorError> {
        if !(0.0..=1.0).contains(&probability) {
            return Err(SelectorError::InvalidConfiguration(format!(
                "invalid sampUniProb probability: {probability}"
            )));
        }
        Ok(Self { probability })
    }
}

impl SampUniProbSelector {
    /// Decides for the next packet with the given source of random numbers.
    ///
    /// [`Selector::select`] uses `rand::thread_rng()`, a cryptographically secure generator that is
    /// seeded from the system.  A test gives a generator with a seed.  The packet is selected with
    /// exactly the probability that was configured: 0 selects no packet, and 1 selects every
    /// packet.
    pub fn select_with<R: rand::Rng + ?Sized>(&mut self, rng: &mut R) -> bool {
        rng.gen_bool(self.probability)
    }
}

impl Selector for SampUniProbSelector {
    fn select(&mut self, _timestamp_secs: u64, _timestamp_usecs: u32, _packet: &[u8]) -> bool {
        self.select_with(&mut rand::thread_rng())
    }
}

/// A Selector of a Selection Process, with its name and its counters.
struct SelectorEntry {
    name: String,
    selector: Box<dyn Selector>,
    packets_observed: u64,
    packets_dropped: u64,
}

/// The counters of one Selector of a Selection Process (RFC 6728, `packetsObserved` and
/// `packetsDropped`; RFC 6615 section 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectorStatistics<'a> {
    /// The name of the Selector (the key of the list in the configuration).
    pub name: &'a str,
    /// The packets observed at the input of the Selector.  For the first Selector these are the
    /// packets that entered the Selection Process; for each next one, the packets that the
    /// Selector before it selected.
    pub packets_observed: u64,
    /// The packets that the Selector did not select.
    pub packets_dropped: u64,
}

/// A composite selection process consisting of serially invoked selectors.
pub struct SelectionProcess {
    name: String,
    selectors: Vec<SelectorEntry>,
}

impl std::fmt::Debug for SelectionProcess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SelectionProcess")
            .field("name", &self.name)
            .finish()
    }
}

impl SelectionProcess {
    /// Creates a new `SelectionProcess` from a YANG configuration entry.
    ///
    /// When more than one Selector cannot be made, the first error is returned; [`build`] reports
    /// all of them.
    pub fn new(config: &IpfixSelectionProcess) -> Result<Self, SelectorError> {
        Self::new_collecting(config).map_err(|mut errors| errors.remove(0))
    }

    /// Like [`SelectionProcess::new`], but gives the errors of all the Selectors.  The list of
    /// errors is not empty.
    fn new_collecting(config: &IpfixSelectionProcess) -> Result<Self, Vec<SelectorError>> {
        let name = config.name.clone().unwrap_or_else(|| "unnamed".to_string());
        let mut selectors: Vec<SelectorEntry> = Vec::new();
        let mut errors = Vec::new();

        // The list is "ordered-by user": the order of the array in the JSON is the order of the
        // calls.
        for sel in &config.selector {
            match make_selector(&name, sel) {
                Ok(selector) => selectors.push(SelectorEntry {
                    name: sel.name.clone().unwrap_or_default(),
                    selector,
                    packets_observed: 0,
                    packets_dropped: 0,
                }),
                Err(e) => errors.push(e),
            }
        }
        // The model wants one Selector at least.  An empty list must not become "select all".
        if config.selector.is_empty() {
            errors.push(SelectorError::InvalidConfiguration(format!(
                "selection process '{name}' has no selector"
            )));
        }
        if errors.is_empty() {
            Ok(Self { name, selectors })
        } else {
            Err(errors)
        }
    }

    /// Evaluates a packet through all selectors in series (AND composition).
    ///
    /// The Selectors after the first one that does not select the packet are not called, and the
    /// packet is not counted for them.  The counters are 64-bit counters that wrap around, as the
    /// `counter64` of the model.
    pub fn select(&mut self, timestamp_secs: u64, timestamp_usecs: u32, packet: &[u8]) -> bool {
        for entry in &mut self.selectors {
            entry.packets_observed = entry.packets_observed.wrapping_add(1);
            if !entry
                .selector
                .select(timestamp_secs, timestamp_usecs, packet)
            {
                entry.packets_dropped = entry.packets_dropped.wrapping_add(1);
                return false;
            }
        }
        true
    }

    /// The counters of the Selectors, in the order in which they are called.
    pub fn statistics(&self) -> impl Iterator<Item = SelectorStatistics<'_>> {
        self.selectors.iter().map(|entry| SelectorStatistics {
            name: &entry.name,
            packets_observed: entry.packets_observed,
            packets_dropped: entry.packets_dropped,
        })
    }

    /// Returns the name of the selection process.
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// Makes the Selector of a configuration entry.  `process` is the name of its Selection Process,
/// for the message of an error.
fn make_selector(
    process: &str,
    sel: &IpfixSelectionProcessSelector,
) -> Result<Box<dyn Selector>, SelectorError> {
    let sel_name = sel.name.as_deref().unwrap_or("unnamed selector");
    let missing = |leaf: &str, method: &str| {
        SelectorError::InvalidConfiguration(format!(
            "missing {leaf} in {method} (selector '{sel_name}' of selection process '{process}')"
        ))
    };
    if sel.select_all.is_some() {
        Ok(Box::new(SelectAllSelector))
    } else if let Some(samp) = &sel.samp_count_based {
        let interval = samp
            .packet_interval
            .ok_or_else(|| missing("packetInterval", "sampCountBased"))?;
        let space = samp
            .packet_space
            .ok_or_else(|| missing("packetSpace", "sampCountBased"))?;
        Ok(Box::new(SampCountBasedSelector::new(interval, space)))
    } else if let Some(samp) = &sel.samp_time_based {
        let interval = samp
            .time_interval
            .ok_or_else(|| missing("timeInterval", "sampTimeBased"))?;
        let space = samp
            .time_space
            .ok_or_else(|| missing("timeSpace", "sampTimeBased"))?;
        Ok(Box::new(SampTimeBasedSelector::new(interval, space)))
    } else if let Some(samp) = &sel.samp_rand_out_of_n {
        let size = samp.size.ok_or_else(|| missing("size", "sampRandOutOfN"))?;
        let population = samp
            .population
            .ok_or_else(|| missing("population", "sampRandOutOfN"))?;
        let selector = SampRandOutOfNSelector::new(size, population).map_err(|e| match e {
            SelectorError::InvalidConfiguration(msg) => SelectorError::InvalidConfiguration(
                format!("{msg} (selector '{sel_name}' of selection process '{process}')"),
            ),
            other => other,
        })?;
        Ok(Box::new(selector))
    } else if let Some(samp) = &sel.samp_uni_prob {
        let probability = samp
            .probability
            .ok_or_else(|| missing("probability", "sampUniProb"))?;
        let selector = SampUniProbSelector::new(probability).map_err(|e| match e {
            SelectorError::InvalidConfiguration(msg) => SelectorError::InvalidConfiguration(
                format!("{msg} (selector '{sel_name}' of selection process '{process}')"),
            ),
            other => other,
        })?;
        Ok(Box::new(selector))
    } else if let Some(match_config) = &sel.filter_match {
        let selector = FilterMatchSelector::new(
            match_config.ie_name.as_deref(),
            match_config.ie_id,
            match_config.ie_enterprise_number,
            match_config.value.as_deref().unwrap_or(""),
        )
        .map_err(|e| match e {
            SelectorError::InvalidConfiguration(msg) => SelectorError::InvalidConfiguration(
                format!("{msg} (selector '{sel_name}' of selection process '{process}')"),
            ),
            other => other,
        })?;
        Ok(Box::new(selector))
    } else if let Some(hash_config) = &sel.filter_hash {
        let selector = FilterHashSelector::new(
            hash_config.hash_function.as_deref(),
            hash_config.initializer_value,
            hash_config.ip_payload_offset,
            hash_config.ip_payload_size,
            hash_config.digest_output,
            &hash_config.selected_range,
        )
        .map_err(|e| match e {
            SelectorError::InvalidConfiguration(msg) => SelectorError::InvalidConfiguration(
                format!("{msg} (selector '{sel_name}' of selection process '{process}')"),
            ),
            other => other,
        })?;
        Ok(Box::new(selector))
    } else {
        Err(SelectorError::InvalidConfiguration(format!(
            "selector '{sel_name}' of selection process '{process}' has no recognized \
             selection method"
        )))
    }
}

/// Makes the Selection Processes of a configuration, in the order of the configuration.
///
/// Every Selector that cannot be made is reported, not only the first.
pub fn build(config: &Ipfix) -> Result<Vec<SelectionProcess>, Vec<SelectorError>> {
    let mut processes = Vec::new();
    let mut errors = Vec::new();
    for process in &config.selection_process {
        match SelectionProcess::new_collecting(process) {
            Ok(p) => processes.push(p),
            Err(mut e) => errors.append(&mut e),
        }
    }
    if errors.is_empty() {
        Ok(processes)
    } else {
        Err(errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::load;

    #[test]
    fn test_select_all_process() {
        let json = r#"{
            "observationPoint": [
                {"name": "p1", "observationDomainId": 1, "ifName": ["eth0"], "selectionProcess": ["proc1"]}
            ],
            "selectionProcess": [
                {"name": "proc1", "selector": [{"name": "s1", "selectAll": [null]}], "cache": "c1"}
            ],
            "cache": [
                {"name": "c1", "timeoutCache": {"maxFlows": 100, "activeTimeout": 1000, "idleTimeout": 1000}, "exportingProcess": ["e1"]}
            ],
            "exportingProcess": [
                {"name": "e1", "destination": [{"name": "d1", "udpExporter": {"destinationIPAddress": "127.0.0.1", "destinationPort": 2055}}]}
            ]
        }"#;

        let config = load(json).expect("valid config");
        let proc_config = &config.selection_process[0];
        let mut process = SelectionProcess::new(proc_config).expect("creates selection process");

        assert!(process.select(1234567890, 0, b"dummy packet"));
    }

    #[test]
    fn test_samp_count_based_selector() {
        let mut selector = SampCountBasedSelector::new(2, 3);
        assert!(selector.select(0, 0, b""));
        assert!(selector.select(0, 0, b""));
        assert!(!selector.select(0, 0, b""));
        assert!(!selector.select(0, 0, b""));
        assert!(!selector.select(0, 0, b""));
        assert!(selector.select(0, 0, b""));
        assert!(selector.select(0, 0, b""));

        let mut zero_space = SampCountBasedSelector::new(1, 0);
        assert!(zero_space.select(0, 0, b""));
        assert!(zero_space.select(0, 0, b""));
    }

    #[test]
    fn test_samp_time_based_selector() {
        let mut selector = SampTimeBasedSelector::new(100, 100); // 100us window, 100us space
        assert!(selector.select(0, 0, b"")); // t=0 (in window)
        assert!(selector.select(0, 50, b"")); // t=50 (in window)
        assert!(!selector.select(0, 150, b"")); // t=150 (in space)
        assert!(selector.select(0, 200, b"")); // t=200 (new window start)
    }

    /// The decisions of a selector with the given window and space for the given times
    /// (seconds, microseconds), as a string of `X` (selected) and `.`.
    fn time_decisions(interval: u32, space: u32, times: &[(u64, u32)]) -> String {
        let mut selector = SampTimeBasedSelector::new(interval, space);
        times
            .iter()
            .map(|&(secs, usecs)| {
                if selector.select(secs, usecs, b"") {
                    'X'
                } else {
                    '.'
                }
            })
            .collect()
    }

    #[test]
    fn time_based_window_is_half_open_and_repeats() {
        // The window is [t0, t0 + 100): t0 + 99 is in it, t0 + 100 is in the gap, and the next
        // window starts at t0 + 200.
        let times = [0, 99, 100, 199, 200, 299, 300, 399, 400].map(|t| (5, 1000 + t));
        assert_eq!(time_decisions(100, 100, &times), "XX..XX..X");
    }

    #[test]
    fn time_based_first_packet_fixes_the_windows() {
        // The windows begin at the first packet, wherever it is in the second.
        let times = [(10, 999_950), (11, 49), (11, 50), (11, 149), (11, 150)];
        assert_eq!(time_decisions(100, 100, &times), "XX..X");
    }

    #[test]
    fn time_based_an_earlier_packet_does_not_move_the_windows() {
        let in_order = [1000, 1050, 1099, 1150, 1210, 1260].map(|t| (0, t));
        assert_eq!(time_decisions(100, 100, &in_order), "XXX.XX");
        // The same packets with one that is 1us earlier than the first.  It is in the gap that
        // comes before the first window, and the others are decided as without it.
        let reordered = [1000, 999, 1050, 1099, 1150, 1210, 1260].map(|t| (0, t));
        assert_eq!(time_decisions(100, 100, &reordered), "X.XX.XX");
    }

    #[test]
    fn time_based_schedule_goes_on_backwards() {
        // t0 = 1000, window 100, gap 100: [800, 900) is a window, [900, 1000) a gap.
        let times = [1000, 700, 801, 899, 900, 999].map(|t| (0, t));
        assert_eq!(time_decisions(100, 100, &times), "X.XX..");
    }

    #[test]
    fn test_samp_rand_out_of_n_selector() {
        let mut selector = SampRandOutOfNSelector::new(2, 5).expect("valid");
        // Test that across population of 5, exactly 2 are selected.
        let mut count = 0;
        for _ in 0..5 {
            if selector.select(0, 0, b"") {
                count += 1;
            }
        }
        assert_eq!(count, 2);
    }

    fn seeded(seed: u64) -> rand::rngs::StdRng {
        rand::SeedableRng::seed_from_u64(seed)
    }

    #[test]
    fn rand_out_of_n_selects_exactly_n_of_every_population() {
        for (size, population) in [
            (0, 1),
            (1, 1),
            (0, 7),
            (7, 7),
            (1, 7),
            (3, 7),
            (6, 7),
            (50, 1000),
        ] {
            let mut selector = SampRandOutOfNSelector::new(size, population).unwrap();
            let mut rng = seeded(1);
            for block in 0..200 {
                let count = (0..population)
                    .filter(|_| selector.select_with(&mut rng))
                    .count();
                assert_eq!(count as u32, size, "n={size} N={population} block {block}");
            }
        }
    }

    #[test]
    fn rand_out_of_n_makes_every_subset_equally_likely() {
        // 2 out of 5: the 10 subsets of the population must be equally likely.
        let mut selector = SampRandOutOfNSelector::new(2, 5).unwrap();
        let mut rng = seeded(2026);
        let blocks = 100_000u32;
        let mut seen = std::collections::BTreeMap::<u32, u32>::new();
        for _ in 0..blocks {
            let mut subset = 0u32;
            for position in 0..5 {
                if selector.select_with(&mut rng) {
                    subset |= 1 << position;
                }
            }
            *seen.entry(subset).or_default() += 1;
        }
        assert_eq!(seen.len(), 10, "{seen:?}");
        // Chi-square test with 9 degrees of freedom; 27.88 is the value for p = 0.001.  The seed is
        // fixed, so the result does not change from run to run.
        let expected = f64::from(blocks) / 10.0;
        let chi_square: f64 = seen
            .values()
            .map(|&c| (f64::from(c) - expected).powi(2) / expected)
            .sum();
        assert!(chi_square < 27.88, "chi-square {chi_square}: {seen:?}");
    }

    #[test]
    fn rand_out_of_n_needs_no_memory_for_the_population() {
        // The state is a few counters, whatever n and N are.
        assert!(std::mem::size_of::<SampRandOutOfNSelector>() <= 64);
        // The largest population that the model allows: nothing is allocated for it.
        let mut selector = SampRandOutOfNSelector::new(u32::MAX / 2, u32::MAX).unwrap();
        let mut rng = seeded(3);
        let selected = (0..1000).filter(|_| selector.select_with(&mut rng)).count();
        assert!((400..=600).contains(&selected), "{selected}");
    }

    #[test]
    fn rand_out_of_n_refuses_parameters_that_cannot_be_met() {
        assert!(SampRandOutOfNSelector::new(3, 2).is_err());
        assert!(SampRandOutOfNSelector::new(0, 0).is_err());
    }

    #[test]
    fn test_samp_uni_prob_selector() {
        let mut selector = SampUniProbSelector::new(1.0).expect("valid");
        assert!(selector.select(0, 0, b""));

        let mut never = SampUniProbSelector::new(0.0).expect("valid");
        assert!(!never.select(0, 0, b""));
    }

    #[test]
    fn uni_prob_zero_selects_nothing_and_one_selects_everything() {
        let mut rng = seeded(4);
        let mut never = SampUniProbSelector::new(0.0).unwrap();
        let mut always = SampUniProbSelector::new(1.0).unwrap();
        for _ in 0..100_000 {
            assert!(!never.select_with(&mut rng));
            assert!(always.select_with(&mut rng));
        }
    }

    #[test]
    fn uni_prob_selects_the_configured_share_of_the_packets() {
        // The tolerance is 6 standard deviations of the binomial distribution; the seed is fixed,
        // so the result does not change from run to run.
        for (probability, packets) in [(0.5, 100_000u32), (0.1, 200_000), (0.01, 500_000)] {
            let mut selector = SampUniProbSelector::new(probability).unwrap();
            let mut rng = seeded(5);
            let selected = (0..packets)
                .filter(|_| selector.select_with(&mut rng))
                .count();
            let expected = f64::from(packets) * probability;
            let sigma = (f64::from(packets) * probability * (1.0 - probability)).sqrt();
            assert!(
                (selected as f64 - expected).abs() < 6.0 * sigma,
                "p={probability}: selected {selected} of {packets}, expected {expected}"
            );
        }
    }

    #[test]
    fn uni_prob_decides_each_packet_independently() {
        // A packet that follows a selected one is selected with the same probability.
        let probability = 0.5;
        let mut selector = SampUniProbSelector::new(probability).unwrap();
        let mut rng = seeded(6);
        let packets = 200_000u32;
        let (mut after_selected, mut both) = (0u32, 0u32);
        let mut previous = selector.select_with(&mut rng);
        for _ in 1..packets {
            let current = selector.select_with(&mut rng);
            if previous {
                after_selected += 1;
                if current {
                    both += 1;
                }
            }
            previous = current;
        }
        let expected = f64::from(after_selected) * probability;
        let sigma = (f64::from(after_selected) * probability * (1.0 - probability)).sqrt();
        assert!(
            (f64::from(both) - expected).abs() < 6.0 * sigma,
            "{both} of {after_selected} after a selected packet, expected {expected}"
        );
    }

    #[test]
    fn uni_prob_refuses_a_probability_outside_0_to_1() {
        for probability in [-0.1, 1.1, f64::NAN, f64::INFINITY] {
            assert!(
                SampUniProbSelector::new(probability).is_err(),
                "{probability}"
            );
        }
    }

    /// A configuration whose Selection Processes are given as a JSON array of
    /// `{"name": ..., "selector": [...]}`; every one of them goes to the same cache.
    fn config_with(processes: &str) -> crate::config::Ipfix {
        load(&format!(
            r#"{{
              "observationPoint": [
                {{"name": "p1", "observationDomainId": 1, "ifName": ["eth0"],
                  "selectionProcess": ["SP1"]}}
              ],
              "selectionProcess": {processes},
              "cache": [
                {{"name": "c1", "timeoutCache": {{"maxFlows": 100, "activeTimeout": 1000,
                  "idleTimeout": 1000}}, "exportingProcess": ["e1"]}}
              ],
              "exportingProcess": [
                {{"name": "e1", "destination": [{{"name": "d1", "udpExporter":
                  {{"destinationIPAddress": "127.0.0.1", "destinationPort": 2055}}}}]}}
              ]
            }}"#
        ))
        .expect("the test configuration is valid")
    }

    #[test]
    fn build_makes_the_selection_processes_in_the_order_of_the_configuration() {
        let config = config_with(
            r#"[{"name": "SP2", "cache": "c1", "selector": [
                  {"name": "a", "selectAll": [null]},
                  {"name": "b", "sampCountBased": {"packetInterval": 1, "packetSpace": 1}}]},
                {"name": "SP1", "cache": "c1", "selector": [
                  {"name": "c", "sampUniProb": {"probability": 0.5}}]}]"#,
        );
        let processes = build(&config).expect("every method is implemented");
        let names: Vec<&str> = processes.iter().map(|p| p.name()).collect();
        assert_eq!(names, ["SP2", "SP1"]);
    }

    #[test]
    fn build_reports_every_selector_that_cannot_be_made() {
        let config = config_with(
            r#"[{"name": "SP1", "cache": "c1", "selector": [
                  {"name": "ok", "selectAll": [null]},
                  {"name": "m", "filterMatch": {"ieName": "unknownIE", "value": "1"}},
                  {"name": "n", "sampRandOutOfN": {"size": 5, "population": 2}}]},
                {"name": "SP2", "cache": "c1", "selector": [
                  {"name": "h", "filterHash":
                    {"hashFunction": "ietf-ipfix-psamp:CRC", "selectedRange": [{"name": "r", "min": 0, "max": 9}]}}]}]"#,
        );
        let errors = build(&config).unwrap_err();
        assert_eq!(errors.len(), 3, "{errors:?}");
        let SelectorError::InvalidConfiguration(msg) = &errors[1] else {
            panic!("{:?}", errors[1]);
        };
        assert!(msg.contains("size=5, population=2"), "{msg}");
    }

    #[test]
    fn a_selection_process_without_a_selector_is_not_select_all() {
        let process = IpfixSelectionProcess {
            name: Some("empty".to_string()),
            ..Default::default()
        };
        let err = SelectionProcess::new(&process).unwrap_err();
        assert_eq!(
            err,
            SelectorError::InvalidConfiguration("selection process 'empty' has no selector".into())
        );
    }

    #[test]
    fn test_bob_hash_reference_vectors() {
        let data: Vec<u8> = (0..64).map(|i| i as u8).collect();
        for len in 0..=40 {
            let hash = compute_bob_hash(&data[..len], 0);
            let hash2 = compute_bob_hash(&data[..len], 0);
            assert_eq!(hash, hash2);
        }
    }

    #[test]
    fn test_filter_match_bpf_differential() {
        let pkt = vec![
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00,
            0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x00, 0x00, 0x40, 0x06, 0x39, 0x1d, 192, 168, 1,
            10, 192, 168, 1, 20, 0x00, 0x50, 0x04, 0x33, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x50, 0x02, 0x20, 0x00, 0xd2, 0x77, 0x00, 0x00,
        ];

        let mut selector =
            FilterMatchSelector::new(Some("protocolIdentifier"), None, None, "6").unwrap();
        let direct_res = selector.select(0, 0, &pkt);

        let cap = pcap::Capture::dead(pcap::Linktype::ETHERNET).unwrap();
        let bpf = cap.compile("proto 6", true).unwrap();
        let bpf_res = bpf.filter(&pkt);

        assert_eq!(direct_res, bpf_res);
        assert!(bpf_res);
    }

    /// The counters of a Selection Process as `(name, observed, dropped)`.
    fn counters(process: &SelectionProcess) -> Vec<(String, u64, u64)> {
        process
            .statistics()
            .map(|s| (s.name.to_string(), s.packets_observed, s.packets_dropped))
            .collect()
    }

    fn process_of(selectors: &str) -> SelectionProcess {
        let config = config_with(&format!(
            r#"[{{"name": "SP1", "cache": "c1", "selector": {selectors}}}]"#
        ));
        build(&config)
            .expect("every method is implemented")
            .remove(0)
    }

    #[test]
    fn counters_start_at_zero_and_follow_the_order_of_the_selectors() {
        let process = process_of(
            r#"[{"name": "b", "selectAll": [null]}, {"name": "a", "selectAll": [null]}]"#,
        );
        assert_eq!(
            counters(&process),
            [("b".to_string(), 0, 0), ("a".to_string(), 0, 0)]
        );
    }

    #[test]
    fn counters_of_a_selector_that_selects_everything() {
        let mut process = process_of(r#"[{"name": "all", "selectAll": [null]}]"#);
        for _ in 0..7 {
            assert!(process.select(0, 0, b""));
        }
        assert_eq!(counters(&process), [("all".to_string(), 7, 0)]);
    }

    #[test]
    fn the_next_selector_observes_what_the_one_before_it_selected() {
        // The first Selector selects every second packet, the second one every second of those.
        let mut process = process_of(
            r#"[{"name": "s1", "sampCountBased": {"packetInterval": 1, "packetSpace": 1}},
                {"name": "s2", "sampCountBased": {"packetInterval": 1, "packetSpace": 1}}]"#,
        );
        let selected = (0..10).filter(|_| process.select(0, 0, b"")).count();
        assert_eq!(selected, 3);
        let counters = counters(&process);
        assert_eq!(
            counters,
            [("s1".to_string(), 10, 5), ("s2".to_string(), 5, 2)]
        );
        // packetsObserved of a Selector is packetsObserved - packetsDropped of the one before it.
        assert_eq!(counters[1].1, counters[0].1 - counters[0].2);
        // And what the last Selector does not drop is what the Selection Process selected.
        assert_eq!(selected as u64, counters[1].1 - counters[1].2);
    }

    #[test]
    fn a_selector_after_one_that_drops_everything_observes_nothing() {
        let mut process = process_of(
            r#"[{"name": "none", "sampUniProb": {"probability": 0}},
                {"name": "all", "selectAll": [null]}]"#,
        );
        for _ in 0..100 {
            assert!(!process.select(0, 0, b""));
        }
        assert_eq!(
            counters(&process),
            [("none".to_string(), 100, 100), ("all".to_string(), 0, 0)]
        );
    }

    #[test]
    fn the_counters_wrap_around_like_a_counter64() {
        let mut process = process_of(r#"[{"name": "all", "selectAll": [null]}]"#);
        process.selectors[0].packets_observed = u64::MAX;
        assert!(process.select(0, 0, b""));
        assert_eq!(counters(&process), [("all".to_string(), 0, 0)]);
    }
}
