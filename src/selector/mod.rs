// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! Packet selection processes (PSAMP / RFC 6728).
//!
//! Original: PSAMP selection processes (RFC 5475).

use crate::config::Ipfix;
use crate::config::generated::{IpfixSelectionProcess, IpfixSelectionProcessSelector};

mod protocol_names;

/// Errors that can occur when building or running a selection process or selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectorError {
    /// Configuration is invalid or incomplete for the selector.
    InvalidConfiguration(String),
}

impl std::fmt::Display for SelectorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SelectorError::InvalidConfiguration(msg) => {
                write!(f, "invalid selector configuration: {msg}")
            }
        }
    }
}

impl std::error::Error for SelectorError {}

/// What the Selector Report Interpretation says about a Selector (RFC 5476 section 6.5.2):
/// `selectorAlgorithm` and the Information Elements of its parameters, each with its value as
/// it is exported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectorReport {
    pub algorithm: u16,
    pub parameters: Vec<(u16, Vec<u8>)>,
}

impl SelectorReport {
    fn new<const N: usize>(algorithm: u16, parameters: [(u16, Vec<u8>); N]) -> Self {
        SelectorReport {
            algorithm,
            parameters: parameters.into(),
        }
    }

    /// Systematic count-based Sampling (RFC 5476 section 6.5.2.1).
    fn count_based(interval: u64, space: u64) -> Self {
        let number = |value: u64| (value as u32).to_be_bytes().to_vec();
        Self::new(1, [(305, number(interval)), (306, number(space))])
    }
}

/// A trait representing a single packet selector step.
pub trait Selector: Send + Sync {
    /// Determines whether a packet should be selected.
    /// Takes packet timestamp (seconds, microseconds) and raw packet bytes.
    fn select(&mut self, timestamp_secs: u64, timestamp_usecs: u32, packet: &[u8]) -> bool;

    /// Tells the selector the data link type (DLT_* value) of the packets that it will get.
    ///
    /// The caller calls this when the source of the packets is opened, before the first
    /// packet.  A selector that does not look at the data link header keeps the default, which
    /// accepts every type; one that does returns an error for a type that it cannot read, so
    /// that the packets are not dropped silently.
    fn set_datalink(&mut self, _datalink: i32) -> Result<(), SelectorError> {
        Ok(())
    }

    /// The digest of the last selected packet, for a Hash Function with `digestOutput`.
    fn digest(&self) -> Option<u64> {
        None
    }

    /// The configuration of the Selector, as it is reported to the Collector.
    fn report(&self) -> SelectorReport;
}

/// A selector that selects all packets (`selectAll`).
#[derive(Debug, Clone, Default)]
pub struct SelectAllSelector;

impl Selector for SelectAllSelector {
    fn report(&self) -> SelectorReport {
        // No selectorAlgorithm stands for selectAll: every packet of every interval.
        SelectorReport::count_based(1, 0)
    }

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
    fn report(&self) -> SelectorReport {
        SelectorReport::count_based(self.packet_interval, self.packet_space)
    }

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
    fn report(&self) -> SelectorReport {
        let microseconds = |value: i128| (value as u32).to_be_bytes().to_vec();
        SelectorReport::new(
            2,
            [
                (307, microseconds(self.time_interval_us)),
                (308, microseconds(self.time_space_us)),
            ],
        )
    }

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
    fn report(&self) -> SelectorReport {
        let number = |value: u64| (value as u32).to_be_bytes().to_vec();
        SelectorReport::new(
            3,
            [(309, number(self.size)), (310, number(self.population))],
        )
    }

    fn select(&mut self, _timestamp_secs: u64, _timestamp_usecs: u32, _packet: &[u8]) -> bool {
        self.select_with(&mut rand::thread_rng())
    }
}

/// A selector for property match filtering (`filterMatch`).
///
/// RFC 5475 §6.1: a packet is selected if a field of the packet equals a value.  The field is an
/// Information Element of the IANA IPFIX registry (RFC 7012 obsoleted RFC 5102; the registry is
/// the normative text).  The condition is kept in a [`MatchRule`], and both evaluations are made
/// from it: the BPF program, which `select` runs, and the direct extraction
/// ([`FilterMatchSelector::matches_direct`]), which reads the fields with `packet_parser` and
/// does not need libpcap to run.  The tests compare the two.
///
/// The rules on MAC addresses and on the VLAN identifier are for Ethernet: `set_datalink` refuses
/// another data link type for them.
///
/// Limits of the BPF program, which are not limits of the direct extraction:
/// * at most [`MAX_VLAN_TAGS`] VLAN tags are skipped;
/// * MPLS labels are not skipped (except by the rules on the MPLS label stack sections, which
///   read them);
/// * the transport ports of an IPv6 packet are only found when the transport header follows the
///   IPv6 header directly (RFC 5475 §6.1 leaves the stacked IPv6 headers out of property match);
/// * the Identification of an IPv6 Fragment header is only read where the Fragment header is
///   the first extension header (the fragmentIdentification of the other packets with a
///   Fragment header is not found, and not 0 either).
///
/// A transport header that is cut before its 14th octet (TCP) has no ports for the direct
/// extraction, which asks for what `packet_parser` asks for; BPF finds the ports once the first
/// four octets are there.
#[derive(Clone)]
pub struct FilterMatchSelector {
    /// The Information Element of the configuration.
    ie_id: u16,
    rule: MatchRule,
    datalink: i32,
    bpf: std::sync::Arc<std::sync::Mutex<Vec<pcap::BpfProgram>>>,
}

impl std::fmt::Debug for FilterMatchSelector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilterMatchSelector")
            .field("rule", &self.rule)
            .field("datalink", &self.datalink)
            .finish()
    }
}

/// The condition of a `filterMatch`: one variant for each Information Element that is supported.
#[derive(Debug, Clone, PartialEq, Eq)]
enum MatchRule {
    /// protocolIdentifier (4): the Protocol field of IPv4, and for IPv6 the Next Header field of
    /// the last extension header.
    Protocol(u8),
    /// sourceIPv4Address (8) or sourceIPv6Address (27), in the IP header.
    SourceIp(std::net::IpAddr),
    /// destinationIPv4Address (12) or destinationIPv6Address (28), in the IP header.
    DestinationIp(std::net::IpAddr),
    /// sourceTransportPort (7): TCP, UDP, SCTP and DCCP only.
    SourcePort(u16),
    /// destinationTransportPort (11): TCP, UDP, SCTP and DCCP only.
    DestinationPort(u16),
    /// ipClassOfService (5, 55), ipDiffServCodePoint (195) and ipPrecedence (196): the TOS octet
    /// of IPv4 or the Traffic Class of IPv6, without its lowest `shift` bits.  The shift is 0
    /// for the whole octet, 2 for the DSCP and 5 for the precedence.
    ClassOfService { shift: u8, value: u8 },
    /// flowLabelIPv6 (31): the 20 bits of the Flow Label of the IPv6 header.
    FlowLabel(u32),
    /// fragmentIdentification (54): the Identification of the IPv4 header, or of the IPv6
    /// Fragment header (0 for an IPv6 packet that has none).
    FragmentId(u32),
    /// ipVersion (60): 4 or 6.
    IpVersion(u8),
    /// nextHeaderIPv6 (193): the Next Header field of the IPv6 header, which is the first one
    /// (protocolIdentifier is that of the last header).
    NextHeader(u8),
    /// icmpTypeIPv4 (176), icmpCodeIPv4 (177), icmpTypeIPv6 (178) and icmpCodeIPv6 (179): the
    /// first (type) or the second (code) octet of the ICMP or ICMPv6 header.
    Icmp { v6: bool, code: bool, value: u8 },
    /// icmpTypeCodeIPv4 (32) and icmpTypeCodeIPv6 (139): the type and the code of the ICMP or
    /// ICMPv6 header as one number, `(type * 256) + code`.
    IcmpTypeCode { v6: bool, value: u16 },
    /// sourceMacAddress (56), postSourceMacAddress (81), destinationMacAddress (80) and
    /// postDestinationMacAddress (57): the address of the Ethernet header.
    Mac { destination: bool, address: [u8; 6] },
    /// vlanId (58), postVlanId (59), dot1qVlanId (243) and postDot1qVlanId (254): the VLAN
    /// identifier of the outermost tag (RFC 7133 §5.1: "in the case of a multi-tagged frame,
    /// it represents the outer tag's VLAN identifier").  An untagged frame has none.
    VlanId(u16),
    /// mplsTopLabelStackSection (70) and mplsLabelStackSection2 through 10 (71-79): the label,
    /// Experimental bits, and Bottom of Stack bit of an MPLS label stack section (24 bits).
    MplsLabel { index: usize, value: u32 },
}

/// The protocol number of DCCP.
const IPPROTO_DCCP: u8 = 33;

/// The number of VLAN tags (802.1Q, 802.1ad) that the BPF program skips.  Two is a double
/// tagged (Q-in-Q) frame.  The tags of 802.1Q, 802.1ad and (libpcap 1.9 or later) 0x9100 are
/// all `vlan` for libpcap.
const MAX_VLAN_TAGS: usize = 2;

/// The IPv6 extension headers that `packet_parser` goes through.  A Next Header field of one of
/// them is not the protocolIdentifier of a packet, as the last header is not one of them.
const IPV6_SKIPPED_HEADERS: [u8; 4] = [0, 43, 44, 60];

impl MatchRule {
    /// The value in the type of the Information Element, as the Selector Report has it.
    fn value_octets(&self) -> Vec<u8> {
        let address = |ip: &std::net::IpAddr| match ip {
            std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
            std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        match self {
            MatchRule::Protocol(v) | MatchRule::IpVersion(v) | MatchRule::NextHeader(v) => {
                vec![*v]
            }
            MatchRule::ClassOfService { value, .. } | MatchRule::Icmp { value, .. } => {
                vec![*value]
            }
            MatchRule::SourceIp(ip) | MatchRule::DestinationIp(ip) => address(ip),
            MatchRule::SourcePort(v) | MatchRule::DestinationPort(v) | MatchRule::VlanId(v) => {
                v.to_be_bytes().to_vec()
            }
            MatchRule::IcmpTypeCode { value, .. } => value.to_be_bytes().to_vec(),
            MatchRule::FlowLabel(v) | MatchRule::FragmentId(v) => v.to_be_bytes().to_vec(),
            MatchRule::Mac { address, .. } => address.to_vec(),
            // A label stack section has 3 octets.
            MatchRule::MplsLabel { value, .. } => value.to_be_bytes()[1..].to_vec(),
        }
    }

    /// The BPF expression of the condition, for a packet without VLAN tags.
    ///
    /// The address families are named (`ip`, `ip6`) because the Information Elements are: the
    /// address of an ARP packet is not a sourceIPv4Address.  The ports are only those of the
    /// transport protocols that the Information Elements name.
    fn bpf_expression(&self) -> String {
        match self {
            // `ip6 protochain` follows the extension headers, as the definition of the
            // Information Element does.  `ip6 proto` would see the first Next Header only.
            MatchRule::Protocol(p) if IPV6_SKIPPED_HEADERS.contains(p) => format!("ip proto {p}"),
            MatchRule::Protocol(p) => format!("(ip proto {p}) or (ip6 protochain {p})"),
            MatchRule::SourceIp(ip) => format!("{} src host {ip}", Self::family(ip)),
            MatchRule::DestinationIp(ip) => format!("{} dst host {ip}", Self::family(ip)),
            MatchRule::SourcePort(n) => Self::port_expression("src", 0, *n),
            MatchRule::DestinationPort(n) => Self::port_expression("dst", 2, *n),
            // The bits are compared in place: the octet is `ip[1]` for IPv4, and the 8 bits
            // after the version in the first 16 bits of the IPv6 header.
            MatchRule::ClassOfService { shift, value } => {
                let mask = (0xffu16 << shift) & 0xff;
                let bits = u16::from(*value) << shift;
                format!(
                    "(ip and ip[1] & {mask:#x} = {bits:#x}) \
                     or (ip6 and ip6[0:2] & {:#x} = {:#x})",
                    mask << 4,
                    bits << 4
                )
            }
            MatchRule::FlowLabel(label) => format!("ip6 and ip6[0:4] & 0xfffff = {label}"),
            MatchRule::FragmentId(id) => Self::fragment_id_expression(*id),
            MatchRule::IpVersion(4) => "ip".to_string(),
            MatchRule::IpVersion(_) => "ip6".to_string(),
            // `ip6 proto 17` is not the first Next Header only: libpcap goes through a Fragment
            // header for the numbers of TCP, UDP and the like.  The octet is compared.
            MatchRule::NextHeader(n) => format!("ip6 and ip6[6] = {n}"),
            MatchRule::Icmp { v6, code, value } => {
                format!(
                    "{}[{}] = {value}",
                    if *v6 { "icmp6" } else { "icmp" },
                    u8::from(*code)
                )
            }
            MatchRule::IcmpTypeCode { v6, value } => {
                format!("{}[0:2] = {value}", if *v6 { "icmp6" } else { "icmp" })
            }
            MatchRule::MplsLabel { index, value } => mpls_label_expression(*index, *value, 0),
            MatchRule::Mac {
                destination,
                address,
            } => format!(
                "ether {} host {}",
                if *destination { "dst" } else { "src" },
                address.map(|octet| format!("{octet:02x}")).join(":")
            ),
            // The first `vlan` of an expression is the outermost tag.
            MatchRule::VlanId(id) => format!("vlan {id}"),
        }
    }

    /// The expression for a fragmentIdentification.  The IPv4 Identification has 16 bits.  The
    /// Identification of the IPv6 Fragment header is only read where the Fragment header is
    /// the first extension header (BPF does not go through the others to find it), and the
    /// value 0 is also that of the packets without a Fragment header.
    fn fragment_id_expression(id: u32) -> String {
        let mut alternatives = Vec::new();
        if id <= 0xffff {
            alternatives.push(format!("(ip and ip[4:2] = {id})"));
        }
        alternatives.push(format!("(ip6 and ip6[6] = 44 and ip6[44:4] = {id})"));
        if id == 0 {
            alternatives.push("(ip6 and not ip6 protochain 44)".to_string());
        }
        alternatives.join(" or ")
    }

    /// The expression for a port.  libpcap has `port` for TCP, UDP and SCTP, and nothing for
    /// DCCP, whose ports are read at their offset: after the IPv4 header of a packet that is not
    /// a later fragment, or at octet 40 of an IPv6 packet.  `offset` is that of the port in the
    /// transport header.
    fn port_expression(direction: &str, offset: usize, port: u16) -> String {
        format!(
            "({direction} port {port}) \
             or (ip proto {dccp} and ip[6:2] & 0x1fff = 0 and ip[(ip[0] & 0xf) * 4 + {offset}:2] = {port}) \
             or (ip6 proto {dccp} and ip6[{v6}:2] = {port})",
            dccp = IPPROTO_DCCP,
            v6 = 40 + offset,
        )
    }

    fn family(ip: &std::net::IpAddr) -> &'static str {
        if ip.is_ipv4() { "ip" } else { "ip6" }
    }

    /// The BPF expressions for a data link type, one for each number of VLAN tags that is
    /// accepted: a packet is selected when one of them accepts it.
    ///
    /// libpcap remembers the `vlan` keywords that it has read and changes the offsets of
    /// everything after them, in the whole filter.  The alternatives therefore cannot be joined
    /// with `or` in one expression (`(E) or (vlan and (E)) or (vlan and vlan and (E))` does not
    /// accept a packet with one tag): each is compiled alone.  The `vlan` keyword is only for
    /// Ethernet.
    fn bpf_program_expressions(&self, datalink: i32) -> Vec<String> {
        let base = self.bpf_expression();
        // The addresses of the Ethernet header are before the tags, and `vlan` is the tag
        // itself: there is one program for every number of tags.
        if matches!(self, MatchRule::Mac { .. } | MatchRule::VlanId(_)) {
            return vec![base];
        }
        // The expression reads the octets of the Ethernet frame itself, so it has the tags in it.
        if let MatchRule::MplsLabel { index, value } = self {
            let tag_counts = if datalink == crate::packet_parser::DLT_EN10MB {
                MAX_VLAN_TAGS
            } else {
                0
            };
            return (0..=tag_counts)
                .map(|tags| mpls_label_expression(*index, *value, tags))
                .collect();
        }
        let tag_counts = if datalink == crate::packet_parser::DLT_EN10MB {
            MAX_VLAN_TAGS
        } else {
            0
        };
        let mut exprs = Vec::new();
        for tags in 0..=tag_counts {
            exprs.push(format!("{}({base})", "vlan and ".repeat(tags)));
        }
        if datalink == crate::packet_parser::DLT_EN10MB {
            for tags in 0..=tag_counts {
                exprs.push(format!("{}mpls and ({base})", "vlan and ".repeat(tags)));
            }
        }
        exprs
    }

    /// Whether a parsed packet satisfies the condition.
    fn matches(&self, packet: &crate::packet_parser::ParsedPacket) -> bool {
        match self {
            MatchRule::Protocol(p) => packet.protocol == *p,
            MatchRule::SourceIp(ip) => packet.src_ip == *ip,
            MatchRule::DestinationIp(ip) => packet.dst_ip == *ip,
            // `has_ports` is false when there is no transport header with ports, so that the
            // port 0 of ICMP or of a fragment is not a match for the port 0.
            MatchRule::SourcePort(n) => packet.has_ports && packet.src_port == *n,
            MatchRule::DestinationPort(n) => packet.has_ports && packet.dst_port == *n,
            MatchRule::ClassOfService { shift, value } => packet.tos >> shift == *value,
            MatchRule::FlowLabel(label) => packet.af == 10 && packet.ip6_flowlabel == *label,
            MatchRule::FragmentId(id) => packet.frag_id == *id,
            MatchRule::IpVersion(version) => {
                (packet.af == 2 && *version == 4) || (packet.af == 10 && *version == 6)
            }
            MatchRule::NextHeader(n) => packet.af == 10 && packet.ip6_next_header == *n,
            // `has_icmp` is false when there is no ICMP header, so that the type 0 and the
            // code 0 (the echo reply) are not those of a fragment.
            MatchRule::Icmp { v6, code, value } => {
                let (af, protocol) = if *v6 { (10, 58) } else { (2, 1) };
                let octet = if *code {
                    packet.dst_port & 0xff
                } else {
                    packet.dst_port >> 8
                };
                packet.has_icmp
                    && packet.af == af
                    && packet.protocol == protocol
                    && octet == u16::from(*value)
            }
            MatchRule::IcmpTypeCode { v6, value } => {
                let (af, protocol) = if *v6 { (10, 58) } else { (2, 1) };
                packet.has_icmp
                    && packet.af == af
                    && packet.protocol == protocol
                    && packet.dst_port == *value
            }
            MatchRule::MplsLabel { index, value } => packet
                .mpls_labels
                .get(*index)
                .is_some_and(|shim| (*shim >> 8) == *value),
            MatchRule::Mac {
                destination,
                address,
            } => {
                *address
                    == if *destination {
                        packet.dst_mac
                    } else {
                        packet.src_mac
                    }
            }
            MatchRule::VlanId(id) => packet.outer_vlan_id == Some(*id),
        }
    }
}

/// The Information Elements of `filterMatch`, with their identifiers in the IANA registry of
/// IPFIX Information Elements.
const FILTER_MATCH_IES: [(&str, u16); 39] = [
    ("protocolIdentifier", 4),
    ("ipClassOfService", 5),
    ("sourceTransportPort", 7),
    ("sourceIPv4Address", 8),
    ("destinationTransportPort", 11),
    ("destinationIPv4Address", 12),
    ("sourceIPv6Address", 27),
    ("destinationIPv6Address", 28),
    ("flowLabelIPv6", 31),
    ("icmpTypeCodeIPv4", 32),
    ("fragmentIdentification", 54),
    ("postIpClassOfService", 55),
    ("sourceMacAddress", 56),
    ("postDestinationMacAddress", 57),
    ("vlanId", 58),
    ("postVlanId", 59),
    ("ipVersion", 60),
    ("mplsTopLabelStackSection", 70),
    ("mplsLabelStackSection2", 71),
    ("mplsLabelStackSection3", 72),
    ("mplsLabelStackSection4", 73),
    ("mplsLabelStackSection5", 74),
    ("mplsLabelStackSection6", 75),
    ("mplsLabelStackSection7", 76),
    ("mplsLabelStackSection8", 77),
    ("mplsLabelStackSection9", 78),
    ("mplsLabelStackSection10", 79),
    ("destinationMacAddress", 80),
    ("postSourceMacAddress", 81),
    ("icmpTypeCodeIPv6", 139),
    ("icmpTypeIPv4", 176),
    ("icmpCodeIPv4", 177),
    ("icmpTypeIPv6", 178),
    ("icmpCodeIPv6", 179),
    ("nextHeaderIPv6", 193),
    ("ipDiffServCodePoint", 195),
    ("ipPrecedence", 196),
    ("dot1qVlanId", 243),
    ("postDot1qVlanId", 254),
];

/// The identifier of the Information Element that `ieName` and `ieId` of a `filterMatch` name.
///
/// The YANG model has them as a choice, so a file normally has one of them; when both are given
/// they must name the same Information Element.  A name or an identifier that is not in
/// [`FILTER_MATCH_IES`] is refused, also when the other one is.
fn resolve_filter_match_ie(name: Option<&str>, id: Option<u16>) -> Result<u16, SelectorError> {
    let unsupported = |what: String| {
        SelectorError::InvalidConfiguration(format!("unsupported IE for filterMatch: {what}"))
    };
    let from_name = match name {
        Some(n) => match FILTER_MATCH_IES.iter().find(|(known, _)| *known == n) {
            Some((_, found)) => Some(*found),
            None => return Err(unsupported(n.to_string())),
        },
        None => None,
    };
    match (from_name, id) {
        (Some(from_name), Some(id)) if from_name != id => {
            Err(SelectorError::InvalidConfiguration(format!(
                "contradiction between ieName '{}' and ieId {id}",
                name.unwrap_or_default()
            )))
        }
        (Some(from_name), _) => Ok(from_name),
        (None, Some(id)) if FILTER_MATCH_IES.iter().any(|(_, known)| *known == id) => Ok(id),
        (None, Some(id)) => Err(unsupported(format!("ieId {id}"))),
        (None, None) => Err(SelectorError::InvalidConfiguration(
            "filterMatch has neither ieName nor ieId".to_string(),
        )),
    }
}

fn parse_ip<T: std::str::FromStr + Into<std::net::IpAddr>>(
    value: &str,
    family: &str,
) -> Result<std::net::IpAddr, SelectorError> {
    value.parse::<T>().map(Into::into).map_err(|_| {
        SelectorError::InvalidConfiguration(format!("invalid {family} address: {value}"))
    })
}

/// The value of a `protocolIdentifier`: the number (an `unsigned8`, which may have a `+`), or a
/// keyword of the IANA registry of protocol numbers.  The value is not trimmed: a string of the
/// JSON or XML file is what it is.
fn parse_protocol(value: &str) -> Result<u8, SelectorError> {
    value
        .parse::<u8>()
        .ok()
        .or_else(|| protocol_names::protocol_number(value))
        .ok_or_else(|| {
            SelectorError::InvalidConfiguration(format!("invalid protocol value: {value}"))
        })
}

/// An unsigned number of at most `max`, in decimal (a `+` is allowed, as for a protocol).
fn parse_bounded(value: &str, max: u32, what: &str) -> Result<u32, SelectorError> {
    value
        .parse::<u32>()
        .ok()
        .filter(|number| *number <= max)
        .ok_or_else(|| {
            SelectorError::InvalidConfiguration(format!("invalid {what}: {value} (0 to {max})"))
        })
}

/// A MAC address of six pairs of hexadecimal digits, separated by `:` or by `-` (one of them
/// for all, as `aa:bb:cc:dd:ee:ff` or `AA-BB-CC-DD-EE-FF`).
fn parse_mac(value: &str) -> Result<[u8; 6], SelectorError> {
    let invalid = || SelectorError::InvalidConfiguration(format!("invalid MAC address: {value}"));
    let separator = if value.contains(':') { ':' } else { '-' };
    let pairs: Vec<&str> = value.split(separator).collect();
    if pairs.len() != 6 {
        return Err(invalid());
    }
    let mut address = [0u8; 6];
    for (octet, pair) in address.iter_mut().zip(pairs) {
        if pair.len() != 2 || !pair.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid());
        }
        *octet = u8::from_str_radix(pair, 16).map_err(|_| invalid())?;
    }
    Ok(address)
}

fn parse_port(value: &str) -> Result<u16, SelectorError> {
    value
        .parse::<u16>()
        .map_err(|_| SelectorError::InvalidConfiguration(format!("invalid port: {value}")))
}

/// The BPF expression for the label stack section `index` (0 for the top label) of an MPLS
/// packet that has `tags` VLAN tags (802.1Q or 802.1ad, as `packet_parser` reads them).
///
/// It reads the octets of the Ethernet frame: the EtherType of MPLS (0x8847) must follow the tags,
/// the Bottom of Stack bit must be 0 in every label stack entry before the one that is compared
/// (else the octets are those of the payload), and the 24 bits of the entry (Label, Exp and S;
/// not the TTL) are compared.  `mpls`, the keyword of libpcap, is not used: it cannot compare
/// the Exp and S bits.
fn mpls_label_expression(index: usize, value: u32, tags: usize) -> String {
    let mut terms = Vec::new();
    for tag in 0..tags {
        let tpid = 12 + tag * 4;
        terms.push(format!(
            "(ether[{tpid}:2] = 0x8100 or ether[{tpid}:2] = 0x88a8)"
        ));
    }
    let first = 14 + tags * 4;
    terms.push(format!("ether[{}:2] = 0x8847", first - 2));
    for entry in 0..index {
        // The S bit is the lowest bit of the third octet of an entry.
        terms.push(format!("ether[{}] & 1 = 0", first + entry * 4 + 2));
    }
    terms.push(format!(
        "ether[{}:4] & 0xffffff00 = {:#x}",
        first + index * 4,
        value << 8
    ));
    terms.join(" and ")
}

fn parse_mpls_label(value: &str) -> Result<u32, SelectorError> {
    let invalid = || {
        SelectorError::InvalidConfiguration(format!("invalid MPLS label: {value} (0 to 0xffffff)"))
    };
    let trimmed = value.trim();
    let v = if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).map_err(|_| invalid())?
    } else {
        trimmed
            .parse::<u32>()
            .or_else(|_| u32::from_str_radix(trimmed, 16))
            .map_err(|_| invalid())?
    };
    if v > 0xffffff {
        return Err(invalid());
    }
    Ok(v)
}

/// Compiles the BPF programs of a condition for a data link type.  See
/// [`MatchRule::bpf_program_expressions`].
fn compile_bpf(rule: &MatchRule, datalink: i32) -> Result<Vec<pcap::BpfProgram>, SelectorError> {
    rule.bpf_program_expressions(datalink)
        .iter()
        .map(|expr| {
            let cap = pcap::Capture::dead(pcap::Linktype(datalink)).map_err(|e| {
                SelectorError::InvalidConfiguration(format!("failed to create dead capture: {e}"))
            })?;
            cap.compile(expr, true).map_err(|e| {
                SelectorError::InvalidConfiguration(format!(
                    "invalid BPF expression '{expr}' for the data link type {datalink}: {e}"
                ))
            })
        })
        .collect()
}

impl FilterMatchSelector {
    /// Creates a new `FilterMatchSelector` from configuration, for Ethernet until
    /// [`Selector::set_datalink`] says otherwise.
    ///
    /// The Information Element is given by its name or its ID; when both are given they must be
    /// the same Information Element.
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

        let ie_id = resolve_filter_match_ie(ie_name, ie_id)?;
        let rule = match ie_id {
            4 => MatchRule::Protocol(parse_protocol(value)?),
            8 => MatchRule::SourceIp(parse_ip::<std::net::Ipv4Addr>(value, "IPv4")?),
            12 => MatchRule::DestinationIp(parse_ip::<std::net::Ipv4Addr>(value, "IPv4")?),
            27 => MatchRule::SourceIp(parse_ip::<std::net::Ipv6Addr>(value, "IPv6")?),
            28 => MatchRule::DestinationIp(parse_ip::<std::net::Ipv6Addr>(value, "IPv6")?),
            7 => MatchRule::SourcePort(parse_port(value)?),
            11 => MatchRule::DestinationPort(parse_port(value)?),
            5 | 55 => MatchRule::ClassOfService {
                shift: 0,
                value: parse_bounded(value, 255, "class of service")? as u8,
            },
            195 => MatchRule::ClassOfService {
                shift: 2,
                value: parse_bounded(value, 63, "DSCP")? as u8,
            },
            196 => MatchRule::ClassOfService {
                shift: 5,
                value: parse_bounded(value, 7, "IP precedence")? as u8,
            },
            31 => MatchRule::FlowLabel(parse_bounded(value, 0xfffff, "flow label")?),
            54 => MatchRule::FragmentId(parse_bounded(value, u32::MAX, "fragment identification")?),
            60 => match parse_bounded(value, 255, "IP version")? {
                version @ (4 | 6) => MatchRule::IpVersion(version as u8),
                _ => {
                    return Err(SelectorError::InvalidConfiguration(format!(
                        "invalid IP version: {value} (4 or 6)"
                    )));
                }
            },
            193 => MatchRule::NextHeader(parse_protocol(value)?),
            56 | 81 => MatchRule::Mac {
                destination: false,
                address: parse_mac(value)?,
            },
            57 | 80 => MatchRule::Mac {
                destination: true,
                address: parse_mac(value)?,
            },
            58 | 59 | 243 | 254 => MatchRule::VlanId(parse_bounded(value, 4095, "VLAN ID")? as u16),
            70..=79 => MatchRule::MplsLabel {
                index: (ie_id - 70) as usize,
                value: parse_mpls_label(value)?,
            },
            32 | 139 => MatchRule::IcmpTypeCode {
                v6: ie_id == 139,
                value: parse_bounded(value, 65535, "ICMP type and code")? as u16,
            },
            176 | 178 => MatchRule::Icmp {
                v6: ie_id == 178,
                code: false,
                value: parse_bounded(value, 255, "ICMP type")? as u8,
            },
            177 | 179 => MatchRule::Icmp {
                v6: ie_id == 179,
                code: true,
                value: parse_bounded(value, 255, "ICMP code")? as u8,
            },
            id => unreachable!("resolve_filter_match_ie returned the unsupported ieId {id}"),
        };

        let datalink = crate::packet_parser::DLT_EN10MB;
        let bpf = compile_bpf(&rule, datalink)?;
        Ok(Self {
            ie_id,
            rule,
            datalink,
            bpf: std::sync::Arc::new(std::sync::Mutex::new(bpf)),
        })
    }

    /// Evaluates the condition by reading the fields with `packet_parser`, without BPF.
    ///
    /// `select` does not use this; it is for the tests, which compare it with the BPF program,
    /// and for a build without libpcap (the packets of such a source are not read by libpcap
    /// either).
    pub fn matches_direct(&self, packet: &[u8]) -> bool {
        let len = packet.len() as u32;
        let ts = crate::common::TimeVal {
            tv_sec: 0,
            tv_usec: 0,
        };
        crate::packet_parser::parse_packet(
            self.datalink,
            packet,
            len,
            len,
            crate::common::TrackLevel::Full,
            false,
            ts,
        )
        .is_ok_and(|parsed| self.rule.matches(&parsed))
    }
}

impl Selector for FilterMatchSelector {
    fn report(&self) -> SelectorReport {
        SelectorReport::new(5, [(self.ie_id, self.rule.value_octets())])
    }

    /// Evaluates whether the packet matches the filter using the compiled BPF program.
    /// BPF handles layer 2 (including VLAN) and layer 3/4 inspection efficiently in production.
    fn select(&mut self, _timestamp_secs: u64, _timestamp_usecs: u32, packet: &[u8]) -> bool {
        self.bpf
            .lock()
            .unwrap()
            .iter()
            .any(|program| program.filter(packet))
    }

    /// Compiles the programs again for the data link type.  A type that `packet_parser` does not
    /// read, or that libpcap cannot compile the expression for (it cannot for `DLT_PPP`), is an
    /// error.
    fn set_datalink(&mut self, datalink: i32) -> Result<(), SelectorError> {
        if !crate::packet_parser::datalink_supported(datalink) {
            return Err(SelectorError::InvalidConfiguration(format!(
                "filterMatch does not support the data link type {datalink}"
            )));
        }
        let bpf = compile_bpf(&self.rule, datalink)?;
        self.bpf = std::sync::Arc::new(std::sync::Mutex::new(bpf));
        self.datalink = datalink;
        Ok(())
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
    datalink: i32,
    /// `digestOutput`.
    digest_output: bool,
    /// The hash value of the last packet.
    hash: u64,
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
        if let Some(iv) = initializer_value
            && iv > u64::from(u32::MAX)
        {
            return Err(SelectorError::InvalidConfiguration(format!(
                "initializerValue {iv} exceeds u32::MAX"
            )));
        }
        if let Some(h) = hash_function
            && h != "ietf-ipfix-psamp:BOB"
            && h != "BOB"
        {
            return Err(SelectorError::InvalidConfiguration(format!(
                "unsupported hash function: {h}"
            )));
        }
        let ip_payload_size = ip_payload_size.unwrap_or(8) as usize;
        if ip_payload_size > 116 {
            return Err(SelectorError::InvalidConfiguration(format!(
                "ipPayloadSize {ip_payload_size} exceeds maximum 116"
            )));
        }

        let mut selected_range = Vec::new();
        for r in ranges {
            let min = r.min.unwrap_or(0);
            let max = r.max.unwrap_or(u64::MAX);
            if min > max {
                return Err(SelectorError::InvalidConfiguration(format!(
                    "invalid selectedRange: min ({min}) > max ({max})"
                )));
            }
            selected_range.push((min, max));
        }
        if selected_range.is_empty() {
            selected_range.push((0, u64::MAX));
        }

        Ok(Self {
            initializer_value: initializer_value.unwrap_or(0) as u32,
            ip_payload_offset: ip_payload_offset.unwrap_or(0) as usize,
            ip_payload_size,
            selected_range,
            datalink: crate::packet_parser::DLT_EN10MB,
            digest_output: digest_output == Some(true),
            hash: 0,
        })
    }
}

impl FilterHashSelector {
    /// The octets of the IP payload that go into the hash input.  A payload that ends early
    /// gives what it has, maybe nothing: the Hash Function runs with the shorter input
    /// (RFC 5476 section 6.5.2.6, and `ipPayloadSize` of RFC 6728).
    fn hashed_payload<'a>(&self, payload: &'a [u8]) -> &'a [u8] {
        let start = self.ip_payload_offset.min(payload.len());
        let rest = &payload[start..];
        &rest[..self.ip_payload_size.min(rest.len())]
    }
}

impl Selector for FilterHashSelector {
    fn report(&self) -> SelectorReport {
        // BOB has 32 bits: the ranges are limited to them, and they must not overlap
        // (section 6.5.2.6).
        let max = u64::from(u32::MAX);
        let mut ranges: Vec<(u64, u64)> = self
            .selected_range
            .iter()
            .filter(|range| range.0 <= max)
            .map(|range| (range.0, range.1.min(max)))
            .collect();
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (from, to) in ranges {
            match merged.last_mut() {
                Some(last) if from <= last.1 + 1 => last.1 = last.1.max(to),
                _ => merged.push((from, to)),
            }
        }
        let number = |value: u64| (value as u32).to_be_bytes().to_vec();
        let mut parameters = vec![
            (327, number(self.ip_payload_offset as u64)),
            (328, number(self.ip_payload_size as u64)),
            (329, number(0)),
            (330, number(max)),
        ];
        for (from, to) in merged {
            parameters.push((331, number(from)));
            parameters.push((332, number(to)));
        }
        // A boolean of IPFIX is 1 (true) or 2 (false).
        parameters.push((333, vec![if self.digest_output { 1 } else { 2 }]));
        SelectorReport {
            algorithm: 6,
            parameters,
        }
    }

    /// Selects packets based on the BOB hash function applied to packet fields
    /// according to RFC 5475 §6.2.4.1 (supporting both IPv4 and IPv6, VLAN tags, MPLS label stacks, and zero-allocation stack buffer).
    fn select(&mut self, _timestamp_secs: u64, _timestamp_usecs: u32, packet: &[u8]) -> bool {
        let mut offset = 0;
        let is_ipv4;
        if self.datalink == crate::packet_parser::DLT_EN10MB {
            if packet.len() < 14 {
                return false;
            }
            offset = 14;
            let mut eth_type = u16::from_be_bytes([packet[12], packet[13]]);
            // Skip 802.1Q (0x8100) or 802.1ad (0x88a8) VLAN tags to locate the inner EtherType/IP header
            while eth_type == 0x8100 || eth_type == 0x88a8 {
                if packet.len() < offset + 4 {
                    return false;
                }
                eth_type = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
                offset += 4;
            }
            if eth_type == 0x8847 {
                // MPLS: the hash input is made of the fields of the IP packet, so skip the label
                // stack down to the entry with the bottom of stack bit, as the packet parser
                // does, and take the IP version for the EtherType.
                let mut labels = 0;
                loop {
                    if packet.len() < offset + 4 {
                        return false;
                    }
                    let bottom = packet[offset + 2] & 0x01 != 0;
                    offset += 4;
                    labels += 1;
                    if bottom {
                        break;
                    }
                    // The packet parser refuses a stack of 255 entries without the bottom of stack.
                    if labels == 255 {
                        return false;
                    }
                }
                eth_type = match packet.get(offset).map(|b| b >> 4) {
                    Some(4) => 0x0800,
                    Some(6) => 0x86dd,
                    _ => return false,
                };
            }
            if eth_type == 0x0800 {
                is_ipv4 = true;
            } else if eth_type == 0x86dd {
                is_ipv4 = false;
            } else {
                return false;
            }
        } else {
            // Raw IP or other link types without Ethernet header
            if packet.is_empty() {
                return false;
            }
            let version = (packet[0] >> 4) & 0x0f;
            if version == 4 {
                is_ipv4 = true;
            } else if version == 6 {
                is_ipv4 = false;
            } else {
                return false;
            }
        }

        // Stack buffer for hash input to avoid heap allocation per packet
        let mut input = [0u8; 128];
        let (input_len, ok) = if is_ipv4 {
            // IPv4 hash input (RFC 5475 §6.2.4.1):
            // - IP identification (2 bytes)
            // - Flags and fragment offset (2 bytes)
            // - Source IP address (4 bytes)
            // - Destination IP address (4 bytes)
            // - Configurable IP payload bytes starting at ipPayloadOffset
            if packet.len() < offset + 20 {
                return false;
            }
            let ip_packet = &packet[offset..];
            let version_ihl = ip_packet[0];
            if (version_ihl >> 4) != 4 {
                return false;
            }
            let ihl = ((version_ihl & 0x0F) * 4) as usize;
            if ihl < 20 || ip_packet.len() < ihl {
                return false;
            }
            let ip_id = &ip_packet[4..6];
            let flags_frag = &ip_packet[6..8];
            let src_ip = &ip_packet[12..16];
            let dst_ip = &ip_packet[16..20];
            // The payload ends where the Total Length says, before any padding of the link
            // layer.  0 is what a capture has before segmentation offload has set it.
            let end = match usize::from(u16::from_be_bytes([ip_packet[2], ip_packet[3]])) {
                0 => ip_packet.len(),
                total if total < ihl => return false,
                total => total.min(ip_packet.len()),
            };
            let payload = self.hashed_payload(&ip_packet[ihl..end]);

            let needed = 2 + 2 + 4 + 4 + payload.len();
            if needed > input.len() {
                return false;
            }
            input[0..2].copy_from_slice(ip_id);
            input[2..4].copy_from_slice(flags_frag);
            input[4..8].copy_from_slice(src_ip);
            input[8..12].copy_from_slice(dst_ip);
            input[12..12 + payload.len()].copy_from_slice(payload);
            (12 + payload.len(), true)
        } else {
            // IPv6 hash input (RFC 5475 §6.2.4.1):
            // - Payload length (2 bytes)
            // - Bytes 10, 11, 14, 15, 16 of IPv6 source address (5 bytes)
            // - Bytes 10, 11, 14, 15, 16 of IPv6 destination address (5 bytes)
            // - Configurable IP payload bytes starting at ipPayloadOffset
            if packet.len() < offset + 40 {
                return false;
            }
            let ip_packet = &packet[offset..];
            let payload_len = &ip_packet[4..6];
            let src_addr = &ip_packet[8..24];
            let dst_addr = &ip_packet[24..40];

            let src_bytes = [
                src_addr[9],
                src_addr[10],
                src_addr[13],
                src_addr[14],
                src_addr[15],
            ];
            let dst_bytes = [
                dst_addr[9],
                dst_addr[10],
                dst_addr[13],
                dst_addr[14],
                dst_addr[15],
            ];

            // A Payload Length of 0 is that of a packet with nothing after the header (Next
            // Header 59), of a jumbogram, or of segmentation offload.
            let end = match usize::from(u16::from_be_bytes([payload_len[0], payload_len[1]])) {
                0 if ip_packet[6] != 59 => ip_packet.len(),
                length => (40 + length).min(ip_packet.len()),
            };
            let payload = self.hashed_payload(&ip_packet[40..end]);

            let needed = 2 + 5 + 5 + payload.len();
            if needed > input.len() {
                return false;
            }
            input[0..2].copy_from_slice(payload_len);
            input[2..7].copy_from_slice(&src_bytes);
            input[7..12].copy_from_slice(&dst_bytes);
            input[12..12 + payload.len()].copy_from_slice(payload);
            (12 + payload.len(), true)
        };

        if !ok {
            return false;
        }

        let hash = compute_bob_hash(&input[..input_len], self.initializer_value) as u64;

        self.hash = hash;

        // Check if hash falls within any of the configured selected ranges (RFC 5475 §7.2)
        for &(min, max) in &self.selected_range {
            if hash >= min && hash <= max {
                return true;
            }
        }
        false
    }

    fn digest(&self) -> Option<u64> {
        self.digest_output.then_some(self.hash)
    }

    fn set_datalink(&mut self, datalink: i32) -> Result<(), SelectorError> {
        if !crate::packet_parser::datalink_supported(datalink) {
            return Err(SelectorError::InvalidConfiguration(format!(
                "filterHash does not support the data link type {datalink}"
            )));
        }
        self.datalink = datalink;
        Ok(())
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
    fn report(&self) -> SelectorReport {
        SelectorReport::new(4, [(311, self.probability.to_be_bytes().to_vec())])
    }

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
    /// `selectionSequenceId` of this instance, which the caller gives.
    pub sequence_id: u64,
    /// `selectorId` of the first Selector; the others follow.  [`build`] gives the Selectors
    /// of a configuration their IDs, the same ones every time.
    first_selector_id: u64,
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
            Ok(Self {
                sequence_id: 0,
                first_selector_id: 1,
                name,
                selectors,
            })
        } else {
            Err(errors)
        }
    }

    /// The digests of the packet that `select()` has just taken, in the order of the
    /// Selectors.
    pub fn digests(&self) -> Vec<u64> {
        self.selectors
            .iter()
            .filter_map(|entry| entry.selector.digest())
            .collect()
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

    /// Tells every Selector the data link type of the packets.  See [`Selector::set_datalink`].
    /// The first error is returned; the Selectors before it have the new type.
    pub fn set_datalink(&mut self, datalink: i32) -> Result<(), SelectorError> {
        for entry in &mut self.selectors {
            entry.selector.set_datalink(datalink)?;
        }
        Ok(())
    }

    /// The counters of the Selectors, in the order in which they are called.
    pub fn statistics(&self) -> impl Iterator<Item = SelectorStatistics<'_>> {
        self.selectors.iter().map(|entry| SelectorStatistics {
            name: &entry.name,
            packets_observed: entry.packets_observed,
            packets_dropped: entry.packets_dropped,
        })
    }

    /// The `selectorId` and the report of each Selector, in the order in which they are
    /// called.
    pub fn reports(&self) -> impl Iterator<Item = (u64, SelectorReport)> {
        (self.first_selector_id..)
            .zip(&self.selectors)
            .map(|(id, entry)| (id, entry.selector.report()))
    }

    /// The packets at the input of the first Selector, and those that each Selector selected.
    pub fn counters(&self) -> (u64, Vec<u64>) {
        let observed = self.selectors.first().map_or(0, |s| s.packets_observed);
        let selected = self
            .selectors
            .iter()
            .map(|s| s.packets_observed - s.packets_dropped)
            .collect();
        (observed, selected)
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
        let selector = SampRandOutOfNSelector::new(size, population).map_err(
            |SelectorError::InvalidConfiguration(msg)| {
                SelectorError::InvalidConfiguration(format!(
                    "{msg} (selector '{sel_name}' of selection process '{process}')"
                ))
            },
        )?;
        Ok(Box::new(selector))
    } else if let Some(samp) = &sel.samp_uni_prob {
        let probability = samp
            .probability
            .ok_or_else(|| missing("probability", "sampUniProb"))?;
        let selector = SampUniProbSelector::new(probability).map_err(
            |SelectorError::InvalidConfiguration(msg)| {
                SelectorError::InvalidConfiguration(format!(
                    "{msg} (selector '{sel_name}' of selection process '{process}')"
                ))
            },
        )?;
        Ok(Box::new(selector))
    } else if let Some(match_config) = &sel.filter_match {
        let selector = FilterMatchSelector::new(
            match_config.ie_name.as_deref(),
            match_config.ie_id,
            match_config.ie_enterprise_number,
            match_config.value.as_deref().unwrap_or(""),
        )
        .map_err(|SelectorError::InvalidConfiguration(msg)| {
            SelectorError::InvalidConfiguration(format!(
                "{msg} (selector '{sel_name}' of selection process '{process}')"
            ))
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
        .map_err(|SelectorError::InvalidConfiguration(msg)| {
            SelectorError::InvalidConfiguration(format!(
                "{msg} (selector '{sel_name}' of selection process '{process}')"
            ))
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
    let mut selector_id = 1;
    for process in &config.selection_process {
        match SelectionProcess::new_collecting(process) {
            Ok(mut p) => {
                p.first_selector_id = selector_id;
                selector_id += p.selectors.len() as u64;
                processes.push(p);
            }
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
        let SelectorError::InvalidConfiguration(msg) = &errors[1];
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
    fn filter_hash_refuses_too_large_payload_size() {
        let ranges = [];
        assert!(
            FilterHashSelector::new(Some("BOB"), None, None, Some(117), None, &ranges).is_err()
        );
        assert!(FilterHashSelector::new(Some("BOB"), None, None, Some(116), None, &ranges).is_ok());
    }

    #[test]
    fn filter_hash_supports_zero_payload_size_and_raw_ip() {
        let ranges = [];
        let mut selector =
            FilterHashSelector::new(Some("BOB"), None, None, Some(0), None, &ranges).unwrap();
        selector
            .set_datalink(crate::packet_parser::DLT_RAW)
            .unwrap();
        // IPv4 raw packet (version 4)
        let raw_ipv4 = ipv4_packet(6, 0, &ports_1234_80(20));
        assert!(selector.select(0, 0, &raw_ipv4));
    }

    /// An Ethernet frame with the VLAN tags (TPIDs), the MPLS label stack of `labels` entries
    /// (none: the EtherType of `ip` instead) and the IP packet `ip`.
    fn hash_frame(tpids: &[u16], labels: usize, ip: &[u8]) -> Vec<u8> {
        let mut frame = vec![0u8; 12];
        for tpid in tpids {
            frame.extend_from_slice(&tpid.to_be_bytes());
            frame.extend_from_slice(&100u16.to_be_bytes());
        }
        let ethertype = match (labels, ip[0] >> 4) {
            (0, 4) => 0x0800u16,
            (0, _) => 0x86dd,
            _ => 0x8847,
        };
        frame.extend_from_slice(&ethertype.to_be_bytes());
        for n in 0..labels {
            let bottom = u32::from(n + 1 == labels);
            frame.extend_from_slice(
                &((0x12345u32 << 12) | (5 << 9) | (bottom << 8) | 64).to_be_bytes(),
            );
        }
        frame.extend_from_slice(ip);
        frame
    }

    /// The fields of the IP packet are the hash input, so a frame with MPLS labels (and VLAN
    /// tags) is selected exactly as the frame of the same IP packet without them: the two
    /// halves of the hash range split the packets, whatever the encapsulation is.
    #[test]
    fn filter_hash_selects_mpls_frames_as_the_ip_packet() {
        let half = |min: u64, max: u64| {
            let range =
                crate::config::generated::IpfixSelectionProcessSelectorFilterHashSelectedRange {
                    name: None,
                    min: Some(min),
                    max: Some(max),
                };
            FilterHashSelector::new(Some("BOB"), None, None, None, None, &[range]).unwrap()
        };
        let mut low = half(0, 0x7fff_ffff);
        let mut high = half(0x8000_0000, u64::from(u32::MAX));
        let (mut in_low, mut in_high) = (0, 0);
        for n in 0..40u8 {
            let mut l4 = ports_1234_80(8);
            l4[1] = n;
            let v4 = ipv4_packet(17, 0, &l4);
            let v6 = ipv6_packet(17, &l4);
            for ip in [&v4, &v6] {
                let plain = hash_frame(&[], 0, ip);
                let expected = (low.select(0, 0, &plain), high.select(0, 0, &plain));
                assert_ne!(expected.0, expected.1, "the halves split the packets");
                in_low += usize::from(expected.0);
                in_high += usize::from(expected.1);
                for (tpids, labels) in [
                    (&[][..], 1),
                    (&[][..], 3),
                    (&[][..], 11),
                    (&[0x8100][..], 2),
                    (&[0x88a8, 0x8100][..], 1),
                ] {
                    let frame = hash_frame(tpids, labels, ip);
                    assert_eq!(
                        (low.select(0, 0, &frame), high.select(0, 0, &frame)),
                        expected,
                        "{labels} labels, tags {tpids:x?}"
                    );
                }
            }
        }
        assert!(in_low > 0 && in_high > 0, "{in_low} and {in_high}");
    }

    /// A label stack without the bottom of stack bit in the frame, one that has no IP packet
    /// after it, and one of 255 entries without the bottom of stack bit are not selected.
    #[test]
    fn filter_hash_refuses_a_broken_mpls_label_stack() {
        let mut selector =
            FilterHashSelector::new(Some("BOB"), None, None, None, None, &[]).unwrap();
        let ip = ipv4_packet(17, 0, &ports_1234_80(8));
        assert!(selector.select(0, 0, &hash_frame(&[], 2, &ip)));
        let mut cut = hash_frame(&[], 2, &ip);
        cut.truncate(14 + 4);
        assert!(
            !selector.select(0, 0, &cut),
            "the bottom of stack is not in the frame"
        );
        let mut no_ip = hash_frame(&[], 2, &ip);
        no_ip[14 + 8] = 0x55;
        assert!(!selector.select(0, 0, &no_ip), "version 5 after the labels");
        let mut stack = vec![0u8; 12];
        stack.extend_from_slice(&0x8847u16.to_be_bytes());
        for _ in 0..255 {
            stack.extend_from_slice(&[0, 0x12, 0x30, 64]);
        }
        stack.extend_from_slice(&ip);
        assert!(
            !selector.select(0, 0, &stack),
            "255 entries without the bottom of stack"
        );
        // The 255th entry with the bottom of stack bit is the end of the stack, as in C.
        stack[14 + 254 * 4 + 2] |= 0x01;
        assert!(selector.select(0, 0, &stack));
    }

    /// The hash values of the frames, for a selector that takes every hash value.
    fn digests(offset: u64, size: u64, frames: &[&[u8]]) -> Vec<u64> {
        let mut selector =
            FilterHashSelector::new(None, None, Some(offset), Some(size), Some(true), &[]).unwrap();
        frames
            .iter()
            .map(|frame| {
                assert!(selector.select(0, 0, frame));
                selector.digest().unwrap()
            })
            .collect()
    }

    #[test]
    fn filter_hash_hashes_a_short_payload_as_it_is() {
        for ip in [
            ipv4_packet(17, 0, &ports_1234_80(8)),
            ipv6_packet(17, &ports_1234_80(8)),
        ] {
            let frame = hash_frame(&[], 0, &ip);
            let mut padded = frame.clone();
            padded.extend_from_slice(&[0xa5; 18]);
            // The payload has 8 octets: a larger size takes the same input, and the padding
            // of the link layer is not part of it.
            let expected = digests(0, 8, &[&frame])[0];
            assert_eq!(digests(0, 32, &[&frame, &padded]), [expected, expected]);
            // An offset beyond the payload leaves the header fields only.
            let header = digests(0, 0, &[&frame])[0];
            assert_ne!(header, expected);
            assert_eq!(digests(64, 8, &[&frame, &padded]), [header, header]);
        }
    }

    #[test]
    fn filter_hash_takes_the_captured_octets_when_the_length_is_not_set() {
        let mut v4 = ipv4_packet(17, 0, &ports_1234_80(8));
        let mut v6 = ipv6_packet(17, &ports_1234_80(8));
        for (ip, field) in [(&mut v4, 2), (&mut v6, 4)] {
            let expected = digests(0, 8, &[&hash_frame(&[], 0, ip)])[0];
            ip[field..field + 2].fill(0);
            let unset = digests(0, 8, &[&hash_frame(&[], 0, ip)])[0];
            // The IPv6 Payload Length is part of the hash input, the IPv4 Total Length is not.
            if field == 2 {
                assert_eq!(unset, expected);
            } else {
                assert_ne!(unset, digests(0, 0, &[&hash_frame(&[], 0, ip)])[0]);
            }
        }
    }

    #[test]
    fn test_filter_match_corpus_differential() {
        let make_ipv4 = |proto: u8, src_ip: &[u8; 4], dst_ip: &[u8; 4], l4: &[u8]| {
            let mut pkt = vec![0; 14];
            pkt[12..14].copy_from_slice(&[0x08, 0x00]);
            let mut ip = vec![
                0x45,
                0x00,
                0x00,
                (20 + l4.len()) as u8,
                0x00,
                0x01,
                0x00,
                0x00,
                64,
                proto,
                0,
                0,
            ];
            ip.extend_from_slice(src_ip);
            ip.extend_from_slice(dst_ip);
            pkt.extend_from_slice(&ip);
            pkt.extend_from_slice(l4);
            pkt
        };

        let l4_tcp = vec![
            0x04, 0xd2, 0x00, 0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x02, 0x20, 0x00, 0, 0, 0, 0,
        ];
        let l4_udp = vec![0x04, 0xd2, 0x00, 0x50, 0x00, 0x08, 0, 0];
        let l4_sctp = vec![0x04, 0xd2, 0x00, 0x50, 0, 0, 0, 0];
        let l4_icmp = vec![0x08, 0x00, 0, 0, 0, 0, 0, 0];

        let ip1 = [10, 0, 0, 1];
        let ip2 = [10, 0, 0, 2];

        let tcp4 = make_ipv4(6, &ip1, &ip2, &l4_tcp);
        let udp4 = make_ipv4(17, &ip1, &ip2, &l4_udp);
        let sctp4 = make_ipv4(132, &ip1, &ip2, &l4_sctp);
        let icmp4 = make_ipv4(1, &ip1, &ip2, &l4_icmp);

        let mut vlan_tcp4 = vec![0; 14];
        vlan_tcp4[12..14].copy_from_slice(&[0x81, 0x00]);
        vlan_tcp4.extend_from_slice(&[0x00, 0x64]);
        vlan_tcp4.extend_from_slice(&[0x08, 0x00]);
        vlan_tcp4.extend_from_slice(&tcp4[14..]);

        let mut tcp6 = vec![0; 14];
        tcp6[12..14].copy_from_slice(&[0x86, 0xDD]);
        let mut ip6_hdr = vec![0x60, 0x00, 0x00, 0x00, 0x00, 20, 6, 64];
        ip6_hdr.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        ip6_hdr.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        tcp6.extend_from_slice(&ip6_hdr);
        tcp6.extend_from_slice(&l4_tcp);

        let mut frag4 = make_ipv4(17, &ip1, &ip2, &l4_udp);
        frag4[6..8].copy_from_slice(&[0x20, 0x01]);
        frag4.truncate(34);

        let mut arp = vec![0; 14];
        arp[12..14].copy_from_slice(&[0x08, 0x06]);
        arp.extend_from_slice(&[0; 14]);
        arp.extend_from_slice(&ip1);
        arp.extend_from_slice(&[0; 6]);
        arp.extend_from_slice(&ip2);

        let packets = [
            ("tcp4", &tcp4),
            ("udp4", &udp4),
            ("sctp4", &sctp4),
            ("icmp4", &icmp4),
            ("vlan tcp4", &vlan_tcp4),
            ("tcp6", &tcp6),
            ("frag4", &frag4),
            ("arp", &arp),
        ];

        let rules = [
            (
                "protocolIdentifier",
                "6",
                [true, false, false, false, true, true, false, false],
            ),
            (
                "sourceIPv4Address",
                "10.0.0.1",
                [true, true, true, true, true, false, true, false],
            ),
            (
                "sourceTransportPort",
                "1234",
                [true, true, true, false, true, true, false, false],
            ),
            (
                "sourceTransportPort",
                "0",
                [false, false, false, false, false, false, false, false],
            ),
        ];

        for (ie, val, expected) in rules {
            let mut selector = FilterMatchSelector::new(Some(ie), None, None, val).unwrap();
            for (i, (_, pkt)) in packets.iter().enumerate() {
                let res = selector.select(0, 0, pkt);
                assert_eq!(
                    res, expected[i],
                    "rule {ie}={val} on packet {}: got {res}, expected {}",
                    packets[i].0, expected[i]
                );
            }
        }
    }

    // ---- filterMatch: the BPF program, the direct extraction and the Information Elements ----

    fn eth_frame(ethertype: u16, body: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 12];
        p.extend_from_slice(&ethertype.to_be_bytes());
        p.extend_from_slice(body);
        p
    }

    /// An IPv4 packet 10.0.0.1 -> 10.0.0.2 with the flags and fragment offset field `frag`.
    fn ipv4_packet(protocol: u8, frag: u16, l4: &[u8]) -> Vec<u8> {
        let mut ip = vec![
            0x45,
            0,
            0,
            (20 + l4.len()) as u8,
            0,
            1,
            (frag >> 8) as u8,
            frag as u8,
            64,
            protocol,
            0,
            0,
            10,
            0,
            0,
            1,
            10,
            0,
            0,
            2,
        ];
        ip.extend_from_slice(l4);
        ip
    }

    /// An IPv6 packet ::1 -> ::2.
    fn ipv6_packet(next_header: u8, body: &[u8]) -> Vec<u8> {
        let mut ip = vec![0x60, 0, 0, 0, 0, body.len() as u8, next_header, 64];
        let mut src = [0u8; 16];
        src[15] = 1;
        let mut dst = [0u8; 16];
        dst[15] = 2;
        ip.extend_from_slice(&src);
        ip.extend_from_slice(&dst);
        ip.extend_from_slice(body);
        ip
    }

    /// `len` octets of a transport header with the ports 1234 -> 80.
    fn ports_1234_80(len: usize) -> Vec<u8> {
        let mut h = vec![0u8; len];
        h[0..2].copy_from_slice(&1234u16.to_be_bytes());
        h[2..4].copy_from_slice(&80u16.to_be_bytes());
        h
    }

    /// What a packet of the corpus has, as the definitions of the Information Elements say.
    struct Truth {
        name: &'static str,
        packet: Vec<u8>,
        /// 4 or 6; 0 for a packet that is not IP.
        ip_version: u8,
        /// The protocolIdentifier.
        protocol: u8,
        /// The ports of a TCP, UDP, SCTP or DCCP header that is there.
        ports: Option<(u16, u16)>,
        /// Whether the BPF program finds those ports (see the limits of `FilterMatchSelector`).
        bpf_finds_ports: bool,
    }

    fn corpus() -> Vec<Truth> {
        let tagged = |tag_type: u16, vid: u16, inner: &[u8]| {
            let mut body = vid.to_be_bytes().to_vec();
            body.extend_from_slice(&0x0800u16.to_be_bytes());
            body.extend_from_slice(inner);
            eth_frame(tag_type, &body)
        };
        let tcp4 = ipv4_packet(6, 0, &ports_1234_80(20));
        let mut hop_by_hop = vec![6u8, 0, 1, 4, 0, 0, 0, 0];
        hop_by_hop.extend_from_slice(&ports_1234_80(20));
        let mut arp = vec![0u8; 14];
        arp.extend_from_slice(&[10, 0, 0, 1]);
        arp.extend_from_slice(&[0; 6]);
        arp.extend_from_slice(&[10, 0, 0, 2]);
        let q_in_q = {
            // 802.1ad outer tag, 802.1Q inner tag
            let mut inner = 200u16.to_be_bytes().to_vec();
            inner.extend_from_slice(&0x0800u16.to_be_bytes());
            inner.extend_from_slice(&tcp4);
            let mut outer = 100u16.to_be_bytes().to_vec();
            outer.extend_from_slice(&0x8100u16.to_be_bytes());
            outer.extend_from_slice(&inner);
            eth_frame(0x88a8, &outer)
        };
        let t = |name, packet, ip_version, protocol, ports: Option<(u16, u16)>| Truth {
            name,
            packet,
            ip_version,
            protocol,
            ports,
            bpf_finds_ports: ports.is_some(),
        };
        vec![
            t("tcp4", eth_frame(0x0800, &tcp4), 4, 6, Some((1234, 80))),
            t(
                "udp4",
                eth_frame(0x0800, &ipv4_packet(17, 0, &ports_1234_80(8))),
                4,
                17,
                Some((1234, 80)),
            ),
            t(
                "sctp4",
                eth_frame(0x0800, &ipv4_packet(132, 0, &ports_1234_80(12))),
                4,
                132,
                Some((1234, 80)),
            ),
            t(
                "dccp4",
                eth_frame(0x0800, &ipv4_packet(33, 0, &ports_1234_80(16))),
                4,
                33,
                Some((1234, 80)),
            ),
            // The type and the code of ICMP are not ports: 0x0800 is not a destination port.
            t(
                "icmp4",
                eth_frame(0x0800, &ipv4_packet(1, 0, &[8, 0, 0, 0, 0, 0, 0, 0])),
                4,
                1,
                None,
            ),
            t(
                "vlan tcp4",
                tagged(0x8100, 100, &tcp4),
                4,
                6,
                Some((1234, 80)),
            ),
            t("q-in-q tcp4", q_in_q, 4, 6, Some((1234, 80))),
            t(
                "tcp6",
                eth_frame(0x86dd, &ipv6_packet(6, &ports_1234_80(20))),
                6,
                6,
                Some((1234, 80)),
            ),
            // The protocolIdentifier is the Next Header of the last header, not of the first.
            Truth {
                bpf_finds_ports: false,
                ..t(
                    "tcp6 hop-by-hop",
                    eth_frame(0x86dd, &ipv6_packet(0, &hop_by_hop)),
                    6,
                    6,
                    Some((1234, 80)),
                )
            },
            t(
                "udp4 first fragment",
                eth_frame(0x0800, &ipv4_packet(17, 0x2000, &ports_1234_80(8))),
                4,
                17,
                Some((1234, 80)),
            ),
            // No transport header: what is at its place is data of the fragmented packet.
            t(
                "udp4 later fragment",
                eth_frame(0x0800, &ipv4_packet(17, 0x0001, &ports_1234_80(8))),
                4,
                17,
                None,
            ),
            t("arp", eth_frame(0x0806, &arp[14..]), 0, 0, None),
        ]
    }

    #[test]
    fn filter_match_bpf_and_direct_extraction_follow_the_information_elements() {
        let rules: [(&str, &str); 13] = [
            ("protocolIdentifier", "6"),
            ("protocolIdentifier", "33"),
            ("protocolIdentifier", "0"),
            ("sourceIPv4Address", "10.0.0.1"),
            ("destinationIPv4Address", "10.0.0.2"),
            ("sourceIPv6Address", "::1"),
            ("destinationIPv6Address", "::2"),
            ("sourceTransportPort", "1234"),
            ("destinationTransportPort", "80"),
            ("destinationTransportPort", "2048"),
            ("sourceTransportPort", "0"),
            ("destinationTransportPort", "0"),
            ("sourceIPv4Address", "10.0.0.2"),
        ];
        for (ie, value) in rules {
            let mut selector = FilterMatchSelector::new(Some(ie), None, None, value).unwrap();
            for t in corpus() {
                let ports = t.ports;
                let truth = match ie {
                    "protocolIdentifier" => t.ip_version != 0 && t.protocol.to_string() == value,
                    "sourceIPv4Address" => t.ip_version == 4 && value == "10.0.0.1",
                    "destinationIPv4Address" => t.ip_version == 4 && value == "10.0.0.2",
                    "sourceIPv6Address" => t.ip_version == 6 && value == "::1",
                    "destinationIPv6Address" => t.ip_version == 6 && value == "::2",
                    "sourceTransportPort" => ports.is_some_and(|p| p.0.to_string() == value),
                    "destinationTransportPort" => ports.is_some_and(|p| p.1.to_string() == value),
                    _ => unreachable!(),
                };
                let bpf_truth = if ie.ends_with("TransportPort") {
                    truth && t.bpf_finds_ports
                } else {
                    truth
                };
                assert_eq!(
                    selector.select(0, 0, &t.packet),
                    bpf_truth,
                    "BPF: {ie}={value} on {}",
                    t.name
                );
                assert_eq!(
                    selector.matches_direct(&t.packet),
                    truth,
                    "direct: {ie}={value} on {}",
                    t.name
                );
            }
        }
    }

    #[test]
    fn filter_match_does_not_take_the_next_header_of_an_ipv6_extension_header() {
        // Protocol 0 (HOPOPT) is the Next Header of the IPv6 header of the packet below, but the
        // protocolIdentifier is that of the last header, which is TCP.
        let mut hop_by_hop = vec![6u8, 0, 1, 4, 0, 0, 0, 0];
        hop_by_hop.extend_from_slice(&ports_1234_80(20));
        let packet = eth_frame(0x86dd, &ipv6_packet(0, &hop_by_hop));
        for (value, selected) in [("0", false), ("6", true)] {
            let mut selector =
                FilterMatchSelector::new(Some("protocolIdentifier"), None, None, value).unwrap();
            assert_eq!(selector.select(0, 0, &packet), selected, "BPF {value}");
            assert_eq!(selector.matches_direct(&packet), selected, "direct {value}");
        }
    }

    #[test]
    fn filter_match_reads_the_packets_of_every_data_link_type_that_it_accepts() {
        use crate::packet_parser::{DLT_LINUX_SLL, DLT_LOOP, DLT_NULL, DLT_RAW};
        let ip = ipv4_packet(6, 0, &ports_1234_80(20));
        let with_header = |header: &[u8]| {
            let mut p = header.to_vec();
            p.extend_from_slice(&ip);
            p
        };
        let mut sll = vec![0u8; 14];
        sll.extend_from_slice(&0x0800u16.to_be_bytes());
        let packets = [
            (DLT_RAW, ip.clone()),
            (DLT_LINUX_SLL, with_header(&sll)),
            (DLT_NULL, with_header(&2u32.to_ne_bytes())),
            (DLT_LOOP, with_header(&2u32.to_be_bytes())),
        ];
        for (datalink, packet) in packets {
            for (value, selected) in [("1234", true), ("1235", false)] {
                let mut selector =
                    FilterMatchSelector::new(Some("sourceTransportPort"), None, None, value)
                        .unwrap();
                selector.set_datalink(datalink).unwrap();
                assert_eq!(
                    selector.select(0, 0, &packet),
                    selected,
                    "BPF, link type {datalink}, port {value}"
                );
                assert_eq!(
                    selector.matches_direct(&packet),
                    selected,
                    "direct, link type {datalink}, port {value}"
                );
            }
        }
    }

    #[test]
    fn filter_match_compiles_for_every_data_link_type_that_it_accepts() {
        use crate::packet_parser::DLT_PPP;
        for datalink in 0..=200 {
            let mut selector =
                FilterMatchSelector::new(Some("sourceIPv4Address"), None, None, "10.0.0.1")
                    .unwrap();
            // libpcap 1.10 has no filter for DLT_PPP ("link-layer type filtering not
            // implemented"), so the BPF program of the selector cannot be made for it.
            let accepted =
                crate::packet_parser::datalink_supported(datalink) && datalink != DLT_PPP;
            assert_eq!(
                selector.set_datalink(datalink).is_ok(),
                accepted,
                "link type {datalink}"
            );
        }
    }

    #[test]
    fn filter_match_on_the_protocol_is_refused_where_libpcap_cannot_follow_the_ipv6_headers() {
        // `ip6 protochain` is not available for the variable length header of DLT_PFLOG.  The
        // selector says so; it does not look at the first Next Header only.
        let mut selector =
            FilterMatchSelector::new(Some("protocolIdentifier"), None, None, "6").unwrap();
        let err = selector
            .set_datalink(crate::packet_parser::DLT_PFLOG)
            .unwrap_err();
        assert!(err.to_string().contains("protochain"), "{err}");
    }

    #[test]
    fn a_data_link_type_that_filter_match_cannot_read_is_an_error() {
        let config = config_with(
            r#"[{"name": "SP1", "cache": "c1", "selector": [
                  {"name": "all", "selectAll": [null]},
                  {"name": "m", "filterMatch": {"ieName": "protocolIdentifier", "value": "6"}}]}]"#,
        );
        let mut processes = build(&config).unwrap();
        let err = processes[0].set_datalink(147).unwrap_err();
        assert!(err.to_string().contains("147"), "{err}");
        assert!(
            processes[0]
                .set_datalink(crate::packet_parser::DLT_EN10MB)
                .is_ok()
        );
    }

    const FILTER_MATCH_VALUES: [(&str, u16, &str); 39] = [
        ("protocolIdentifier", 4, "6"),
        ("ipClassOfService", 5, "184"),
        ("sourceTransportPort", 7, "80"),
        ("sourceIPv4Address", 8, "10.0.0.1"),
        ("destinationTransportPort", 11, "80"),
        ("destinationIPv4Address", 12, "10.0.0.2"),
        ("sourceIPv6Address", 27, "::1"),
        ("destinationIPv6Address", 28, "::2"),
        ("flowLabelIPv6", 31, "703710"),
        ("icmpTypeCodeIPv4", 32, "2048"),
        ("fragmentIdentification", 54, "4660"),
        ("postIpClassOfService", 55, "184"),
        ("sourceMacAddress", 56, "00:11:22:33:44:55"),
        ("postDestinationMacAddress", 57, "66:77:88:99:aa:bb"),
        ("vlanId", 58, "100"),
        ("postVlanId", 59, "100"),
        ("ipVersion", 60, "4"),
        ("mplsTopLabelStackSection", 70, "0x12345"),
        ("mplsLabelStackSection2", 71, "0x12345"),
        ("mplsLabelStackSection3", 72, "0x12345"),
        ("mplsLabelStackSection4", 73, "0x12345"),
        ("mplsLabelStackSection5", 74, "0x12345"),
        ("mplsLabelStackSection6", 75, "0x12345"),
        ("mplsLabelStackSection7", 76, "0x12345"),
        ("mplsLabelStackSection8", 77, "0x12345"),
        ("mplsLabelStackSection9", 78, "0x12345"),
        ("mplsLabelStackSection10", 79, "0x12345"),
        ("destinationMacAddress", 80, "66:77:88:99:aa:bb"),
        ("postSourceMacAddress", 81, "00:11:22:33:44:55"),
        ("icmpTypeCodeIPv6", 139, "32768"),
        ("icmpTypeIPv4", 176, "8"),
        ("icmpCodeIPv4", 177, "0"),
        ("icmpTypeIPv6", 178, "128"),
        ("icmpCodeIPv6", 179, "0"),
        ("nextHeaderIPv6", 193, "6"),
        ("ipDiffServCodePoint", 195, "46"),
        ("ipPrecedence", 196, "5"),
        ("dot1qVlanId", 243, "100"),
        ("postDot1qVlanId", 254, "100"),
    ];

    #[test]
    fn the_filter_match_elements_are_in_the_table_of_elements() {
        for (name, id, _) in FILTER_MATCH_VALUES {
            let ie = crate::ie::by_name(name).unwrap_or_else(|| panic!("{name}"));
            assert_eq!(ie.id, id, "{name}");
        }
    }

    #[test]
    fn filter_match_takes_the_information_element_by_name_by_id_or_by_both() {
        for (name, id, value) in FILTER_MATCH_VALUES {
            for (n, i) in [(Some(name), None), (None, Some(id)), (Some(name), Some(id))] {
                assert!(
                    FilterMatchSelector::new(n, i, None, value).is_ok(),
                    "name {n:?}, id {i:?}"
                );
            }
        }
    }

    #[test]
    fn filter_match_refuses_a_name_and_an_id_that_differ() {
        for (name, _, value) in FILTER_MATCH_VALUES {
            for (_, other_id, _) in FILTER_MATCH_VALUES {
                if FILTER_MATCH_VALUES
                    .iter()
                    .any(|(n, i, _)| *n == name && *i == other_id)
                {
                    continue;
                }
                let err = FilterMatchSelector::new(Some(name), Some(other_id), None, value)
                    .unwrap_err()
                    .to_string();
                assert!(
                    err.contains(&format!(
                        "contradiction between ieName '{name}' and ieId {other_id}"
                    )),
                    "{err}"
                );
            }
        }
    }

    #[test]
    fn filter_match_refuses_an_information_element_that_it_does_not_support() {
        // A name that is not known is refused also when the identifier is that of a supported
        // Information Element, and so is the name of an Information Element of the registry.
        let cases = [
            (Some("foo"), None, "unsupported IE for filterMatch: foo"),
            (Some("foo"), Some(4), "unsupported IE for filterMatch: foo"),
            (
                Some("octetDeltaCount"),
                Some(1),
                "unsupported IE for filterMatch: octetDeltaCount",
            ),
            (None, Some(99), "unsupported IE for filterMatch: ieId 99"),
            (None, Some(1), "unsupported IE for filterMatch: ieId 1"),
            (None, None, "neither ieName nor ieId"),
        ];
        for (name, id, text) in cases {
            let err = FilterMatchSelector::new(name, id, None, "6")
                .unwrap_err()
                .to_string();
            assert!(err.contains(text), "{name:?} {id:?}: {err}");
        }
    }

    #[test]
    fn filter_match_takes_the_protocol_as_a_number_or_as_a_keyword_of_the_registry() {
        for (value, number) in [
            ("6", 6),
            ("+6", 6),
            ("06", 6),
            ("255", 255),
            ("TCP", 6),
            ("tcp", 6),
            ("Udp", 17),
            ("IPv6-ICMP", 58),
            ("sctp", 132),
        ] {
            let selector = FilterMatchSelector::new(Some("protocolIdentifier"), None, None, value)
                .unwrap_or_else(|e| panic!("{value}: {e}"));
            assert_eq!(selector.rule, MatchRule::Protocol(number), "{value}");
        }
    }

    #[test]
    fn filter_match_refuses_invalid_mpls_labels() {
        for value in ["0x1000000", "16777216", "foo", "-1", "0x1234567"] {
            let err = FilterMatchSelector::new(Some("mplsTopLabelStackSection"), None, None, value)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains(&format!("invalid MPLS label: {value}")),
                "{value:?}: {err}"
            );
        }
    }

    #[test]
    fn filter_match_refuses_a_protocol_that_is_neither_a_number_nor_a_keyword() {
        for value in [
            "", " 6", "6 ", " TCP", "TCP ", "256", "-1", "0x06", "6.0", "ICMPv6", "foo",
        ] {
            let err = FilterMatchSelector::new(Some("protocolIdentifier"), None, None, value)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains(&format!("invalid protocol value: {value}")),
                "{value:?}: {err}"
            );
        }
    }

    #[test]
    fn the_keyword_of_a_protocol_selects_what_the_number_selects() {
        let packet = eth_frame(0x0800, &ipv4_packet(17, 0, &ports_1234_80(8)));
        for (value, selected) in [("udp", true), ("17", true), ("TCP", false)] {
            let mut selector =
                FilterMatchSelector::new(Some("protocolIdentifier"), None, None, value).unwrap();
            assert_eq!(selector.select(0, 0, &packet), selected, "BPF {value}");
            assert_eq!(selector.matches_direct(&packet), selected, "direct {value}");
        }
    }

    /// An IPv4 packet 10.0.0.1 -> 10.0.0.2 with the TOS octet, the Identification and the flags
    /// and fragment offset field that are given.
    fn ipv4_packet_with(tos: u8, id: u16, protocol: u8, l4: &[u8]) -> Vec<u8> {
        let mut ip = ipv4_packet(protocol, 0, l4);
        ip[1] = tos;
        ip[4..6].copy_from_slice(&id.to_be_bytes());
        ip
    }

    /// An IPv6 packet ::1 -> ::2 with the Traffic Class and the Flow Label that are given.
    fn ipv6_packet_with(
        traffic_class: u8,
        flow_label: u32,
        next_header: u8,
        body: &[u8],
    ) -> Vec<u8> {
        let mut ip = ipv6_packet(next_header, body);
        let first = (6u32 << 28) | (u32::from(traffic_class) << 20) | flow_label;
        ip[0..4].copy_from_slice(&first.to_be_bytes());
        ip
    }

    /// A Fragment header (the Next Header is UDP, the offset is 0) followed by a UDP header.
    fn fragment_header_and_udp(id: u32) -> Vec<u8> {
        let mut body = vec![17u8, 0, 0, 0];
        body.extend_from_slice(&id.to_be_bytes());
        body.extend_from_slice(&ports_1234_80(8));
        body
    }

    fn ip_header_corpus() -> Vec<(&'static str, Vec<u8>)> {
        let tcp = ports_1234_80(20);
        let udp = ports_1234_80(8);
        let v4_dscp46 = ipv4_packet_with(0xb8, 0x1234, 6, &tcp);
        let mut vlan = 100u16.to_be_bytes().to_vec();
        vlan.extend_from_slice(&0x0800u16.to_be_bytes());
        vlan.extend_from_slice(&v4_dscp46);
        // Hop-by-Hop options, then the Fragment header
        let mut hop_then_fragment = vec![44u8, 0, 1, 4, 0, 0, 0, 0];
        hop_then_fragment.extend_from_slice(&fragment_header_and_udp(0x0102_0304));
        vec![
            ("v4 dscp46 id 0x1234", eth_frame(0x0800, &v4_dscp46)),
            (
                "v4 plain",
                eth_frame(0x0800, &ipv4_packet_with(0, 0, 6, &tcp)),
            ),
            (
                "v6 tc 0xb8 flow 0xabcde",
                eth_frame(0x86dd, &ipv6_packet_with(0xb8, 0xabcde, 6, &tcp)),
            ),
            (
                "v6 fragment id 0xdeadbeef",
                eth_frame(
                    0x86dd,
                    &ipv6_packet_with(0, 0, 44, &fragment_header_and_udp(0xdead_beef)),
                ),
            ),
            (
                "v6 hop-by-hop then fragment id 0x01020304",
                eth_frame(0x86dd, &ipv6_packet_with(0, 0, 0, &hop_then_fragment)),
            ),
            (
                "v6 plain",
                eth_frame(0x86dd, &ipv6_packet_with(0, 0, 17, &udp)),
            ),
            ("arp", eth_frame(0x0806, &[0u8; 28])),
            ("vlan v4 dscp46 id 0x1234", eth_frame(0x8100, &vlan)),
        ]
    }

    /// Checks which packets of `ip_header_corpus` `ie=value` selects: `both` are those that the
    /// BPF program and the direct extraction select, `direct_only` those that only the direct
    /// extraction does (see the limits in the documentation of `FilterMatchSelector`).
    fn assert_ip_header_selection(ie: &str, value: &str, both: &[&str], direct_only: &[&str]) {
        let mut selector = FilterMatchSelector::new(Some(ie), None, None, value)
            .unwrap_or_else(|e| panic!("{ie}={value}: {e}"));
        for (name, packet) in ip_header_corpus() {
            assert_eq!(
                selector.select(0, 0, &packet),
                both.contains(&name),
                "BPF: {ie}={value} on {name}"
            );
            assert_eq!(
                selector.matches_direct(&packet),
                both.contains(&name) || direct_only.contains(&name),
                "direct: {ie}={value} on {name}"
            );
        }
    }

    #[test]
    fn filter_match_on_the_class_of_service_takes_the_octet_or_the_bits_of_it() {
        // 0xb8 = 184: DSCP 46 (Expedited Forwarding), precedence 5, no ECN.
        let dscp46 = [
            "v4 dscp46 id 0x1234",
            "v6 tc 0xb8 flow 0xabcde",
            "vlan v4 dscp46 id 0x1234",
        ];
        assert_ip_header_selection(
            "ipClassOfService",
            "184",
            &[
                "v4 dscp46 id 0x1234",
                "v6 tc 0xb8 flow 0xabcde",
                "vlan v4 dscp46 id 0x1234",
            ],
            &[],
        );
        assert_ip_header_selection("postIpClassOfService", "184", &dscp46, &[]);
        assert_ip_header_selection("ipDiffServCodePoint", "46", &dscp46, &[]);
        assert_ip_header_selection("ipPrecedence", "5", &dscp46, &[]);
        // Traffic Class 0 is the IPv6 packets without a class, not the IPv4 ones with TOS 0
        // and not the ARP packet.
        assert_ip_header_selection(
            "ipClassOfService",
            "0",
            &[
                "v4 plain",
                "v6 fragment id 0xdeadbeef",
                "v6 hop-by-hop then fragment id 0x01020304",
                "v6 plain",
            ],
            &[],
        );
        // the ECN bits do not count for the DSCP
        assert_ip_header_selection(
            "ipDiffServCodePoint",
            "0",
            &[
                "v4 plain",
                "v6 fragment id 0xdeadbeef",
                "v6 hop-by-hop then fragment id 0x01020304",
                "v6 plain",
            ],
            &[],
        );
        assert_ip_header_selection(
            "ipPrecedence",
            "0",
            &[
                "v4 plain",
                "v6 fragment id 0xdeadbeef",
                "v6 hop-by-hop then fragment id 0x01020304",
                "v6 plain",
            ],
            &[],
        );
    }

    #[test]
    fn filter_match_on_the_ecn_bits_does_not_change_the_dscp() {
        // TOS 0xb9 is DSCP 46 with ECN 01.
        let packet = eth_frame(0x0800, &ipv4_packet_with(0xb9, 0, 6, &ports_1234_80(20)));
        for (ie, value, selected) in [
            ("ipDiffServCodePoint", "46", true),
            ("ipPrecedence", "5", true),
            ("ipClassOfService", "185", true),
            ("ipClassOfService", "184", false),
        ] {
            let mut selector = FilterMatchSelector::new(Some(ie), None, None, value).unwrap();
            assert_eq!(selector.select(0, 0, &packet), selected, "BPF {ie}={value}");
            assert_eq!(
                selector.matches_direct(&packet),
                selected,
                "direct {ie}={value}"
            );
        }
    }

    #[test]
    fn filter_match_on_the_flow_label_selects_ipv6_packets_only() {
        assert_ip_header_selection("flowLabelIPv6", "703710", &["v6 tc 0xb8 flow 0xabcde"], &[]);
        // the label 0 is not that of IPv4 packets
        assert_ip_header_selection(
            "flowLabelIPv6",
            "0",
            &[
                "v6 fragment id 0xdeadbeef",
                "v6 hop-by-hop then fragment id 0x01020304",
                "v6 plain",
            ],
            &[],
        );
    }

    #[test]
    fn filter_match_on_the_fragment_identification_follows_the_definition_of_the_registry() {
        assert_ip_header_selection(
            "fragmentIdentification",
            "4660",
            &["v4 dscp46 id 0x1234", "vlan v4 dscp46 id 0x1234"],
            &[],
        );
        assert_ip_header_selection(
            "fragmentIdentification",
            "3735928559",
            &["v6 fragment id 0xdeadbeef"],
            &[],
        );
        // The value is 0 for an IPv6 packet without a Fragment header.  The Identification
        // of the Fragment header that is not the first extension header is only read by the
        // direct extraction.
        assert_ip_header_selection(
            "fragmentIdentification",
            "0",
            &["v4 plain", "v6 tc 0xb8 flow 0xabcde", "v6 plain"],
            &[],
        );
        assert_ip_header_selection(
            "fragmentIdentification",
            "16909060",
            &[],
            &["v6 hop-by-hop then fragment id 0x01020304"],
        );
    }

    #[test]
    fn filter_match_on_the_ip_version_and_the_next_header_of_ipv6() {
        let v4 = [
            "v4 dscp46 id 0x1234",
            "v4 plain",
            "vlan v4 dscp46 id 0x1234",
        ];
        let v6 = [
            "v6 tc 0xb8 flow 0xabcde",
            "v6 fragment id 0xdeadbeef",
            "v6 hop-by-hop then fragment id 0x01020304",
            "v6 plain",
        ];
        assert_ip_header_selection("ipVersion", "4", &v4, &[]);
        assert_ip_header_selection("ipVersion", "6", &v6, &[]);
        // the first Next Header, not that of the last header (protocolIdentifier)
        assert_ip_header_selection("nextHeaderIPv6", "44", &["v6 fragment id 0xdeadbeef"], &[]);
        assert_ip_header_selection(
            "nextHeaderIPv6",
            "0",
            &["v6 hop-by-hop then fragment id 0x01020304"],
            &[],
        );
        assert_ip_header_selection("nextHeaderIPv6", "TCP", &["v6 tc 0xb8 flow 0xabcde"], &[]);
        assert_ip_header_selection("nextHeaderIPv6", "udp", &["v6 plain"], &[]);
    }

    #[test]
    fn filter_match_refuses_a_value_that_is_out_of_the_range_of_the_ip_header_field() {
        for (ie, value, text) in [
            (
                "ipClassOfService",
                "256",
                "invalid class of service: 256 (0 to 255)",
            ),
            ("postIpClassOfService", "-1", "invalid class of service: -1"),
            ("ipDiffServCodePoint", "64", "invalid DSCP: 64 (0 to 63)"),
            ("ipPrecedence", "8", "invalid IP precedence: 8 (0 to 7)"),
            (
                "flowLabelIPv6",
                "1048576",
                "invalid flow label: 1048576 (0 to 1048575)",
            ),
            (
                "fragmentIdentification",
                "4294967296",
                "invalid fragment identification",
            ),
            ("ipVersion", "5", "invalid IP version: 5 (4 or 6)"),
            ("ipVersion", "1000", "invalid IP version: 1000"),
            ("ipVersion", "v6", "invalid IP version: v6"),
            ("nextHeaderIPv6", "ICMPv6", "invalid protocol value: ICMPv6"),
        ] {
            let err = FilterMatchSelector::new(Some(ie), None, None, value)
                .unwrap_err()
                .to_string();
            assert!(err.contains(text), "{ie}={value}: {err}");
        }
        // the largest values
        for (ie, value) in [
            ("ipClassOfService", "255"),
            ("ipDiffServCodePoint", "63"),
            ("ipPrecedence", "7"),
            ("flowLabelIPv6", "1048575"),
            ("fragmentIdentification", "4294967295"),
            ("ipClassOfService", "+0"),
        ] {
            assert!(
                FilterMatchSelector::new(Some(ie), None, None, value).is_ok(),
                "{ie}={value}"
            );
        }
    }

    fn icmp_corpus() -> Vec<(&'static str, Vec<u8>)> {
        let icmp = |icmp_type: u8, code: u8| vec![icmp_type, code, 0, 0, 0, 0, 0, 0];
        // an ICMPv6 echo request behind a Hop-by-Hop options header
        let mut hop_by_hop = vec![58u8, 0, 1, 4, 0, 0, 0, 0];
        hop_by_hop.extend_from_slice(&icmp(128, 0));
        // UDP and TCP headers whose first octets are those of an ICMP echo request
        let mut udp_like_icmp = ports_1234_80(8);
        udp_like_icmp[0..2].copy_from_slice(&0x0800u16.to_be_bytes());
        udp_like_icmp[2..4].copy_from_slice(&0u16.to_be_bytes());
        let mut tcp_like_icmp6 = ports_1234_80(20);
        tcp_like_icmp6[0..2].copy_from_slice(&0x8000u16.to_be_bytes());
        tcp_like_icmp6[2..4].copy_from_slice(&0u16.to_be_bytes());
        vec![
            (
                "icmp4 echo request",
                eth_frame(0x0800, &ipv4_packet(1, 0, &icmp(8, 0))),
            ),
            (
                "icmp4 echo reply",
                eth_frame(0x0800, &ipv4_packet(1, 0, &icmp(0, 0))),
            ),
            (
                "icmp4 port unreachable",
                eth_frame(0x0800, &ipv4_packet(1, 0, &icmp(3, 3))),
            ),
            // What is at the place of the header is data of the fragmented packet.
            (
                "icmp4 first fragment",
                eth_frame(0x0800, &ipv4_packet(1, 0x2000, &icmp(8, 0))),
            ),
            (
                "icmp4 later fragment",
                eth_frame(0x0800, &ipv4_packet(1, 0x0001, &icmp(8, 0))),
            ),
            (
                "udp4 like icmp4",
                eth_frame(0x0800, &ipv4_packet(17, 0, &udp_like_icmp)),
            ),
            (
                "icmp6 echo request",
                eth_frame(0x86dd, &ipv6_packet(58, &icmp(128, 0))),
            ),
            (
                "icmp6 neighbor solicitation",
                eth_frame(0x86dd, &ipv6_packet(58, &icmp(135, 0))),
            ),
            (
                "icmp6 port unreachable",
                eth_frame(0x86dd, &ipv6_packet(58, &icmp(1, 4))),
            ),
            (
                "icmp6 hop-by-hop then echo request",
                eth_frame(0x86dd, &ipv6_packet(0, &hop_by_hop)),
            ),
            (
                "tcp6 like icmp6",
                eth_frame(0x86dd, &ipv6_packet(6, &tcp_like_icmp6)),
            ),
            (
                "tcp4",
                eth_frame(0x0800, &ipv4_packet(6, 0, &ports_1234_80(20))),
            ),
        ]
    }

    /// Checks which packets of `icmp_corpus` `ie=value` selects, as `assert_ip_header_selection`
    /// does for the packets of `ip_header_corpus`.
    fn assert_icmp_selection(ie: &str, value: &str, both: &[&str], direct_only: &[&str]) {
        let mut selector = FilterMatchSelector::new(Some(ie), None, None, value)
            .unwrap_or_else(|e| panic!("{ie}={value}: {e}"));
        for (name, packet) in icmp_corpus() {
            assert_eq!(
                selector.select(0, 0, &packet),
                both.contains(&name),
                "BPF: {ie}={value} on {name}"
            );
            assert_eq!(
                selector.matches_direct(&packet),
                both.contains(&name) || direct_only.contains(&name),
                "direct: {ie}={value} on {name}"
            );
        }
    }

    #[test]
    fn filter_match_on_the_icmp_type_and_code_selects_the_icmp_of_the_family_only() {
        assert_icmp_selection(
            "icmpTypeIPv4",
            "8",
            &["icmp4 echo request", "icmp4 first fragment"],
            &[],
        );
        // The type 0 is that of the echo reply, which is not a fragment without a header.
        assert_icmp_selection("icmpTypeIPv4", "0", &["icmp4 echo reply"], &[]);
        assert_icmp_selection("icmpTypeIPv4", "3", &["icmp4 port unreachable"], &[]);
        assert_icmp_selection(
            "icmpCodeIPv4",
            "0",
            &[
                "icmp4 echo request",
                "icmp4 echo reply",
                "icmp4 first fragment",
            ],
            &[],
        );
        assert_icmp_selection("icmpCodeIPv4", "3", &["icmp4 port unreachable"], &[]);
        assert_icmp_selection(
            "icmpTypeIPv6",
            "128",
            &["icmp6 echo request"],
            &["icmp6 hop-by-hop then echo request"],
        );
        assert_icmp_selection("icmpTypeIPv6", "135", &["icmp6 neighbor solicitation"], &[]);
        assert_icmp_selection("icmpCodeIPv6", "4", &["icmp6 port unreachable"], &[]);
        assert_icmp_selection(
            "icmpCodeIPv6",
            "0",
            &["icmp6 echo request", "icmp6 neighbor solicitation"],
            &["icmp6 hop-by-hop then echo request"],
        );
    }

    #[test]
    fn filter_match_on_the_icmp_type_and_code_together_is_type_times_256_plus_code() {
        // echo request 8/0 = 2048, echo reply 0/0 = 0, port unreachable 3/3 = 771
        assert_icmp_selection(
            "icmpTypeCodeIPv4",
            "2048",
            &["icmp4 echo request", "icmp4 first fragment"],
            &[],
        );
        assert_icmp_selection("icmpTypeCodeIPv4", "0", &["icmp4 echo reply"], &[]);
        assert_icmp_selection("icmpTypeCodeIPv4", "771", &["icmp4 port unreachable"], &[]);
        // the type is not the code: 8 is the code 8 of the type 0, not the type 8
        assert_icmp_selection("icmpTypeCodeIPv4", "8", &[], &[]);
        // echo request 128/0 = 32768, neighbor solicitation 135/0 = 34560,
        // port unreachable 1/4 = 260
        assert_icmp_selection(
            "icmpTypeCodeIPv6",
            "32768",
            &["icmp6 echo request"],
            &["icmp6 hop-by-hop then echo request"],
        );
        assert_icmp_selection(
            "icmpTypeCodeIPv6",
            "34560",
            &["icmp6 neighbor solicitation"],
            &[],
        );
        assert_icmp_selection("icmpTypeCodeIPv6", "260", &["icmp6 port unreachable"], &[]);
        // the family of the Information Element is that of the packet
        assert_icmp_selection("icmpTypeCodeIPv6", "2048", &[], &[]);
        assert_icmp_selection("icmpTypeCodeIPv4", "32768", &[], &[]);
    }

    #[test]
    fn filter_match_refuses_an_icmp_type_and_code_that_is_not_a_16_bit_number() {
        for (ie, value, text) in [
            (
                "icmpTypeCodeIPv4",
                "65536",
                "invalid ICMP type and code: 65536 (0 to 65535)",
            ),
            ("icmpTypeCodeIPv6", "-1", "invalid ICMP type and code: -1"),
            ("icmpTypeCodeIPv6", "8/0", "invalid ICMP type and code: 8/0"),
        ] {
            let err = FilterMatchSelector::new(Some(ie), None, None, value)
                .unwrap_err()
                .to_string();
            assert!(err.contains(text), "{ie}={value}: {err}");
        }
        for value in ["0", "65535", "+2048"] {
            assert!(
                FilterMatchSelector::new(Some("icmpTypeCodeIPv4"), None, None, value).is_ok(),
                "{value}"
            );
        }
    }

    #[test]
    fn filter_match_refuses_an_icmp_type_or_code_that_is_not_an_octet() {
        for (ie, value, text) in [
            ("icmpTypeIPv4", "256", "invalid ICMP type: 256 (0 to 255)"),
            ("icmpTypeIPv6", "-1", "invalid ICMP type: -1"),
            ("icmpCodeIPv4", "256", "invalid ICMP code: 256 (0 to 255)"),
            ("icmpCodeIPv6", "echo", "invalid ICMP code: echo"),
        ] {
            let err = FilterMatchSelector::new(Some(ie), None, None, value)
                .unwrap_err()
                .to_string();
            assert!(err.contains(text), "{ie}={value}: {err}");
        }
    }

    const SOURCE_MAC: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x5a];
    const DESTINATION_MAC: [u8; 6] = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];

    /// An Ethernet frame of the TCP packet of `ipv4_packet`, with the addresses and the tags
    /// (`(tag protocol identifier, VLAN identifier)`, the outermost first) that are given.
    fn ethernet_frame_with(dst: [u8; 6], src: [u8; 6], tags: &[(u16, u16)]) -> Vec<u8> {
        let mut frame = dst.to_vec();
        frame.extend_from_slice(&src);
        for (tpid, vid) in tags {
            frame.extend_from_slice(&tpid.to_be_bytes());
            frame.extend_from_slice(&vid.to_be_bytes());
        }
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        frame.extend_from_slice(&ipv4_packet(6, 0, &ports_1234_80(20)));
        frame
    }

    fn ethernet_corpus() -> Vec<(&'static str, Vec<u8>)> {
        let frame = |tags: &[(u16, u16)]| ethernet_frame_with(DESTINATION_MAC, SOURCE_MAC, tags);
        vec![
            ("untagged", frame(&[])),
            ("tag 100", frame(&[(0x8100, 100)])),
            ("802.1ad tag 100", frame(&[(0x88a8, 100)])),
            ("q-in-q 100 and 200", frame(&[(0x88a8, 100), (0x8100, 200)])),
            (
                "three tags 100, 200 and 300",
                frame(&[(0x88a8, 100), (0x8100, 200), (0x8100, 300)]),
            ),
            ("tag 0", frame(&[(0x8100, 0)])),
            ("tag 4095", frame(&[(0x8100, 4095)])),
            (
                "other addresses",
                ethernet_frame_with([2; 6], [4; 6], &[(0x8100, 100)]),
            ),
        ]
    }

    /// Checks which frames of `ethernet_corpus` `ie=value` selects, with the BPF program and with
    /// the direct extraction.
    fn assert_ethernet_selection(ie: &str, value: &str, selected: &[&str]) {
        let mut selector = FilterMatchSelector::new(Some(ie), None, None, value)
            .unwrap_or_else(|e| panic!("{ie}={value}: {e}"));
        for (name, packet) in ethernet_corpus() {
            assert_eq!(
                selector.select(0, 0, &packet),
                selected.contains(&name),
                "BPF: {ie}={value} on {name}"
            );
            assert_eq!(
                selector.matches_direct(&packet),
                selected.contains(&name),
                "direct: {ie}={value} on {name}"
            );
        }
    }

    #[test]
    fn filter_match_on_the_mac_addresses_reads_the_ethernet_header_before_the_tags() {
        let from_source = [
            "untagged",
            "tag 100",
            "802.1ad tag 100",
            "q-in-q 100 and 200",
            "three tags 100, 200 and 300",
            "tag 0",
            "tag 4095",
        ];
        // The case of the digits and the separator do not matter.
        for value in [
            "00:11:22:33:44:5a",
            "00:11:22:33:44:5A",
            "00-11-22-33-44-5a",
        ] {
            assert_ethernet_selection("sourceMacAddress", value, &from_source);
            assert_ethernet_selection("postSourceMacAddress", value, &from_source);
        }
        for value in ["66:77:88:99:aa:bb", "66-77-88-99-AA-BB"] {
            assert_ethernet_selection("destinationMacAddress", value, &from_source);
            assert_ethernet_selection("postDestinationMacAddress", value, &from_source);
        }
        // the address of a frame is not that of the other direction
        assert_ethernet_selection("sourceMacAddress", "66:77:88:99:aa:bb", &[]);
        assert_ethernet_selection("destinationMacAddress", "00:11:22:33:44:5a", &[]);
        assert_ethernet_selection(
            "sourceMacAddress",
            "04:04:04:04:04:04",
            &["other addresses"],
        );
    }

    #[test]
    fn filter_match_on_the_vlan_id_takes_the_outermost_tag() {
        let with_outer_100 = [
            "tag 100",
            "802.1ad tag 100",
            "q-in-q 100 and 200",
            "three tags 100, 200 and 300",
            "other addresses",
        ];
        for ie in ["vlanId", "postVlanId", "dot1qVlanId", "postDot1qVlanId"] {
            assert_ethernet_selection(ie, "100", &with_outer_100);
            // not the inner tags (RFC 7133 section 5.1: the outer tag's VLAN identifier)
            assert_ethernet_selection(ie, "200", &[]);
            assert_ethernet_selection(ie, "300", &[]);
            // a tag with the identifier 0 is not an untagged frame
            assert_ethernet_selection(ie, "0", &["tag 0"]);
            assert_ethernet_selection(ie, "4095", &["tag 4095"]);
        }
    }

    #[test]
    fn filter_match_on_the_mac_address_or_the_vlan_id_is_for_ethernet_only() {
        for (ie, value) in [
            ("sourceMacAddress", "00:11:22:33:44:55"),
            ("postDestinationMacAddress", "00:11:22:33:44:55"),
            ("vlanId", "100"),
            ("dot1qVlanId", "100"),
        ] {
            let mut selector = FilterMatchSelector::new(Some(ie), None, None, value).unwrap();
            let err = selector
                .set_datalink(crate::packet_parser::DLT_RAW)
                .unwrap_err()
                .to_string();
            assert!(err.contains("for the data link type 12"), "{ie}: {err}");
            assert!(
                selector
                    .set_datalink(crate::packet_parser::DLT_EN10MB)
                    .is_ok()
            );
        }
    }

    #[test]
    fn filter_match_refuses_a_mac_address_or_a_vlan_id_that_is_not_one() {
        for (ie, value, text) in [
            ("sourceMacAddress", "", "invalid MAC address: "),
            (
                "sourceMacAddress",
                "00:11:22:33:44",
                "invalid MAC address: 00:11:22:33:44",
            ),
            (
                "sourceMacAddress",
                "00:11:22:33:44:55:66",
                "invalid MAC address",
            ),
            (
                "sourceMacAddress",
                "0:11:22:33:44:55",
                "invalid MAC address: 0:11:22:33:44:55",
            ),
            (
                "destinationMacAddress",
                "00:11:22:33:44:gg",
                "invalid MAC address",
            ),
            (
                "destinationMacAddress",
                "+0:11:22:33:44:55",
                "invalid MAC address",
            ),
            (
                "postSourceMacAddress",
                "00:11-22:33:44:55",
                "invalid MAC address",
            ),
            (
                "postSourceMacAddress",
                "0011.2233.4455",
                "invalid MAC address",
            ),
            ("vlanId", "4096", "invalid VLAN ID: 4096 (0 to 4095)"),
            ("dot1qVlanId", "-1", "invalid VLAN ID: -1"),
            ("postVlanId", "vlan100", "invalid VLAN ID: vlan100"),
        ] {
            let err = FilterMatchSelector::new(Some(ie), None, None, value)
                .unwrap_err()
                .to_string();
            assert!(err.contains(text), "{ie}={value:?}: {err}");
        }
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

    /// A label stack entry: Label (20 bits), Exp (3), S (1) and the TTL.
    fn mpls_entry(label: u32, exp: u32, bottom: u32, ttl: u32) -> [u8; 4] {
        ((label << 12) | (exp << 9) | (bottom << 8) | ttl).to_be_bytes()
    }

    /// An Ethernet frame with the VLAN tags (TPIDs) and the MPLS entries before an IPv4 packet.
    fn mpls_frame(tpids: &[u16], entries: &[[u8; 4]]) -> Vec<u8> {
        let mut frame = vec![0u8; 12];
        // Every tag is the TPID, which is the EtherType field before it, and the TCI (VID 100).
        for tpid in tpids {
            frame.extend_from_slice(&tpid.to_be_bytes());
            frame.extend_from_slice(&100u16.to_be_bytes());
        }
        frame.extend_from_slice(&0x8847u16.to_be_bytes());
        for entry in entries {
            frame.extend_from_slice(entry);
        }
        frame.extend_from_slice(&ipv4_packet(17, 0, &ports_1234_80(8)));
        frame
    }

    fn mpls_corpus() -> Vec<(&'static str, Vec<u8>)> {
        // The label 0x12345, Exp 5, the bottom of the stack: the section 0x12345b.
        let single = mpls_entry(0x12345, 5, 1, 64);
        // The label 0x12345, Exp 5, not the bottom (0x12345a), then the label 0x678, Exp 0,
        // the bottom (0x006781).
        let top = mpls_entry(0x12345, 5, 0, 64);
        let bottom = mpls_entry(0x00678, 0, 1, 63);
        vec![
            ("one label", mpls_frame(&[], &[single])),
            ("two labels", mpls_frame(&[], &[top, bottom])),
            ("vlan, two labels", mpls_frame(&[0x8100], &[top, bottom])),
            (
                "802.1ad and 802.1Q, one label",
                mpls_frame(&[0x88a8, 0x8100], &[single]),
            ),
            (
                "three tags, one label",
                mpls_frame(&[0x88a8, 0x8100, 0x8100], &[single]),
            ),
            // The first three octets of an IPv4 header (0x45 0x00 0x00) are a label 0x45000.
            (
                "ipv4",
                eth_frame(0x0800, &ipv4_packet(17, 0, &ports_1234_80(8))),
            ),
        ]
    }

    /// Checks which packets of `mpls_corpus` `ie=value` selects (see `assert_ip_header_selection`).
    fn assert_mpls_selection(ie: &str, value: &str, both: &[&str], direct_only: &[&str]) {
        let mut selector = FilterMatchSelector::new(Some(ie), None, None, value)
            .unwrap_or_else(|e| panic!("{ie}={value}: {e}"));
        for (name, packet) in mpls_corpus() {
            assert_eq!(
                selector.select(0, 0, &packet),
                both.contains(&name),
                "BPF: {ie}={value} on {name}"
            );
            assert_eq!(
                selector.matches_direct(&packet),
                both.contains(&name) || direct_only.contains(&name),
                "direct: {ie}={value} on {name}"
            );
        }
    }

    #[test]
    fn filter_match_on_the_mpls_top_label_compares_label_exp_and_bottom_of_stack() {
        // 0x12345b: Label 0x12345, Exp 5, S 1 (the TTL is not compared).
        assert_mpls_selection(
            "mplsTopLabelStackSection",
            "0x12345b",
            &["one label", "802.1ad and 802.1Q, one label"],
            &["three tags, one label"],
        );
        // The same label with S 0 is the top of the stack of the two labels.
        assert_mpls_selection(
            "mplsTopLabelStackSection",
            "0x12345a",
            &["two labels", "vlan, two labels"],
            &[],
        );
        // Not the Exp bits 5 (0x12345b has them) but 4.
        assert_mpls_selection("mplsTopLabelStackSection", "0x123449", &[], &[]);
        // The first octets of an IPv4 header are not a label: the packet is not MPLS.
        assert_mpls_selection("mplsTopLabelStackSection", "0x450000", &[], &[]);
    }

    #[test]
    fn filter_match_on_a_deeper_mpls_label_needs_the_label_to_be_in_the_stack() {
        assert_mpls_selection(
            "mplsLabelStackSection2",
            "0x006781",
            &["two labels", "vlan, two labels"],
            &[],
        );
        // The stack of "one label" ends at the first entry (S 1): what follows is the IPv4
        // header, 0x450000, and not a label.
        assert_mpls_selection("mplsLabelStackSection2", "0x450000", &[], &[]);
        // No packet has three labels.
        assert_mpls_selection("mplsLabelStackSection3", "0x006781", &[], &[]);
    }
}
