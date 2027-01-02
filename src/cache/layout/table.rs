// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The flow table of a Cache with a Layout: the key of a flow, the aggregation of its packets
//! in `Uni` and `Bi` tables, the counters that must not overflow, and the expiry of a flow
//! (`doc/deprecated/GOFLOWD-CACHE-LAYOUT-DESIGN.en.md`, 4.2.1, 4.7 and 4.7.1).

use crate::flow::FlowKey;
use crate::flow::{FlowHasher, FlowLookupMode, slot_count};
use std::collections::HashMap;
use std::hash::Hasher;
use std::sync::Arc;

use crate::cache::layout::compile::{AGGREGATES, INTERFACES, Layout, SECTIONS, TableMode};
use crate::cache::layout::extract::{ExtractOptions, Value, extract, extract_with};
use crate::cache::layout::pairs::{PAIRS, PairClass};
use crate::cache::queue::ExpiryQueue;
use crate::common::{
    ExpiryKey, ExpiryReason, FLOW_END_REASON_ACTIVE_TIMEOUT, FLOW_END_REASON_END_OF_FLOW,
    FLOW_END_REASON_IDLE_TIMEOUT, FLOW_END_REASON_LACK_OF_RESOURCE, FlowTrackParameters, TimeVal,
    TrackLevel,
};
use crate::expire::ExpireMode;
use crate::packet_parser::ParsedPacket;
use crate::packet_parser::{ip_header_offset, mpls_stack_offset};

/// ipVersion: the address family of the packet.
const IP_VERSION: u16 = 60;
const IPPROTO_ICMP: u8 = 1;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;
const TCP_FIN: u16 = 0x01;
const TCP_RST: u16 = 0x04;

/// The content and the Selection State of the one packet of a Packet Report.
#[derive(Clone, Debug, Default)]
pub struct PacketReport {
    pub ip_header: Vec<u8>,
    pub ip_payload: Vec<u8>,
    /// From the top of the MPLS label stack, and from after its bottom.
    pub mpls_stack: Vec<u8>,
    pub mpls_payload: Vec<u8>,
    pub frame: Vec<u8>,
    /// `dataLinkFrameSize`.
    pub frame_size: u16,
    pub selection_sequence: u64,
    pub digests: Vec<u64>,
}

impl Plan {
    fn section_octets(&self, id: u16) -> usize {
        self.sections
            .iter()
            .find(|s| s.0 == id)
            .map_or(0, |s| usize::from(s.1))
    }
}

/// A flow of a Cache with a Layout.
///
/// The counters and the values of the first packet are kept for the side 0 and the side 1 of a
/// `Bi` table (see [`LayoutFlowTable`]); a `Uni` flow has the side 0 only.
#[derive(Clone, Debug)]
pub struct LayoutFlow {
    /// The values of the key fields, in the order of the Layout, in the standard length.  In a
    /// `Bi` table the directional values are those of the side 0 and then the side 1.
    pub key: Arc<[u8]>,
    pub flow_seq: u64,
    pub flow_start: TimeVal,
    pub flow_last: TimeVal,
    pub octets: [u64; 2],
    pub packets: [u64; 2],
    /// The OR of the TCP flags of the packets of each side.
    pub tcp_flags: [u16; 2],
    /// For each side, the values of the first packet of that side, for the non-key fields that
    /// export it (`LayoutFlowTable::firsts()` gives the Information Element of each place).
    pub first: [Vec<Option<Value>>; 2],
    /// The interface of the first packet, when the caller tells it.
    pub interface: Option<u32>,
    /// What only a Packet Report (`immediateCache`) has.
    pub report: Option<Box<PacketReport>>,
    /// The side of the first packet (RFC 5103, Initiator); 0 in a `Uni` table.
    pub initiator: u8,
    pub expiry_key: Option<ExpiryKey>,
    pub expiry_reason: ExpiryReason,
    pub flow_end_reason: u8,
    /// What `dump-flows` shows of the flow: only with `Layout::softflowd_keys`.
    pub endpoints: Option<Box<Endpoints>>,
}

/// The ends of a flow of the preset, in the order and with the fields of the fixed flow table.
#[derive(Clone, Debug)]
pub struct Endpoints {
    pub key: FlowKey,
    /// The IPv6 flow label of the packet that made the flow, on its side.
    pub flow_label: [u32; 2],
}

/// What happened to a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The packet is counted in a flow.
    Counted,
    /// The packet has no value for a key field of the Layout, so it is not measured.
    NotMatching,
    /// The packet is larger than the counter of the Layout can hold, so it is not measured.
    TooLarge,
    /// The packet is of a new flow and the `permanentCache` is full.
    Full,
}

/// The counts of a table.
#[derive(Clone, Debug, Default)]
pub struct LayoutStats {
    pub packets: u64,
    pub not_matching: u64,
    pub too_large: u64,
    pub flows_created: u64,
    /// The packets of new flows that a full `permanentCache` did not take.
    pub not_created: u64,
    pub flows_expired: u64,
    /// The flows that were made due at once because the table was over its limit.
    pub flows_force_expired: u64,
    /// The flows by the reason of the expiry (`ExpiryReason as usize`).
    pub expired: [u64; 11],
}

/// What a Layout says about the table, worked out once.
#[derive(Debug)]
struct Plan {
    mode: TableMode,
    /// Each packet is one record.
    immediate: bool,
    /// The flows stay, and are reported every this many seconds.
    export_interval: Option<u32>,
    /// The packet sections of the Layout and their largest lengths.
    sections: Vec<(u16, u16)>,
    /// The Information Element of each key field.
    keys: Vec<u16>,
    /// The places in `keys` of the two ends of each pair of directional Key Fields.
    swaps: Vec<(usize, usize)>,
    /// The same pairs in the order of comparison: addresses, ports, MAC addresses.
    order: Vec<(usize, usize)>,
    /// The non-key fields that export the value of the first packet.
    firsts: Vec<u16>,
    /// The offset of protocolIdentifier in the key, when it is a key field.
    protocol_offset: Option<usize>,
    /// What the Layout changes in the values of the Information Elements.
    options: ExtractOptions,
    /// The largest value that the counters of octets and of packets can hold.
    octet_limit: u64,
    packet_limit: u64,
    /// The values of the counters above which a flow is expired (`counterWatermark`).
    octet_watermark: u64,
    packet_watermark: u64,
    zero_missing_keys: bool,
    softflowd_keys: bool,
}

/// The largest value of an unsigned integer of `length` octets.
pub fn largest(length: u16) -> u128 {
    if length >= 16 {
        u128::MAX
    } else {
        (1u128 << (8 * u32::from(length))) - 1
    }
}

/// The largest value that a counter of `length` octets holds, in the `u64` of a flow.
fn counter_limit(length: u16) -> u64 {
    u64::try_from(largest(length)).unwrap_or(u64::MAX)
}

/// `percent` of the number of values of a counter whose largest value is `limit`, but not more
/// than `limit`.
fn watermark(limit: u64, percent: u8) -> u64 {
    // floor((limit + 1) * percent / 100) in u64, the fraction cut off.  limit + 1 is split into
    // hundreds * 100 + rest so that nothing overflows below 100 percent; at 100 percent of an
    // 8-octet counter the sum saturates and is then cut to the limit.
    let percent = u64::from(percent);
    let (hundreds, rest) = (limit / 100, limit % 100 + 1);
    (hundreds * percent)
        .saturating_add(rest * percent / 100)
        .min(limit)
}

/// The record of what a flow of a `permanentCache` has counted, whose counters then start
/// at 0 again: they are delta counters.
fn report_of(flow: &mut LayoutFlow) -> LayoutFlow {
    let mut report = flow.clone();
    report.flow_end_reason = FLOW_END_REASON_ACTIVE_TIMEOUT;
    flow.octets = [0, 0];
    flow.packets = [0, 0];
    flow.tcp_flags = [0, 0];
    report
}

/// The time that the expiry is judged by: the time of the last packet with `-a` (adjust_time),
/// otherwise the clock.
///
/// Original: `scan_expiries()` in `expire.rs`
pub fn current_sec(param: &FlowTrackParameters) -> u32 {
    if param.adjust_time && param.last_packet_time.tv_sec > 0 {
        param.last_packet_time.tv_sec as u32
    } else {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0)
    }
}

/// The non-key fields of `layout` that export the value of the first packet of a side, in
/// their order in `LayoutFlow::first`.
pub fn firsts(layout: &Layout) -> Vec<u16> {
    let mut out = Vec::new();
    for field in layout.fields.iter().filter(|f| !f.key) {
        let id = field.ie.id;
        if !AGGREGATES.contains(&id) && !out.contains(&id) {
            out.push(id);
        }
    }
    out
}

impl Plan {
    fn new(layout: &Layout) -> Plan {
        let mut keys = Vec::new();
        let mut protocol_offset = None;
        let mut offset = 0;
        for field in layout.fields.iter().filter(|f| f.key) {
            if field.ie.id == 4 {
                protocol_offset = Some(offset);
            }
            offset += usize::from(field.length);
            keys.push(field.ie.id);
        }
        let mut pairs: Vec<(PairClass, usize, usize)> = Vec::new();
        if layout.mode == TableMode::Bi {
            for pair in &PAIRS {
                let place = |id| keys.iter().position(|&k| k == id);
                if let (Some(a), Some(b)) = (place(pair.source), place(pair.destination)) {
                    pairs.push((pair.class, a, b));
                }
            }
        }
        let swaps = pairs.iter().map(|&(_, a, b)| (a, b)).collect();
        pairs.sort();
        let order = pairs.iter().map(|&(_, a, b)| (a, b)).collect();
        // An IPv4 packet has the mapped address in the IPv6 address elements, so the address
        // family is a part of the key, whether or not the Layout names ipVersion: `::ffff:10.0.0.1`
        // of IPv6 and `10.0.0.1` of IPv4 are two flows.  It is the last key, so it is after the
        // keys of the Layout (the export finds them by their order) and is not exported.
        if layout.ipv4_map_ipv6 && !keys.contains(&IP_VERSION) {
            keys.push(IP_VERSION);
        }

        let firsts = firsts(layout);
        let mut octet_limit = u64::MAX;
        let mut packet_limit = u64::MAX;
        for field in layout.fields.iter().filter(|f| !f.key) {
            match field.ie.id {
                1 => octet_limit = octet_limit.min(counter_limit(field.length)),
                2 => packet_limit = packet_limit.min(counter_limit(field.length)),
                _ => {}
            }
        }
        Plan {
            mode: layout.mode,
            immediate: layout.immediate,
            export_interval: layout.export_interval,
            sections: layout
                .fields
                .iter()
                .filter(|f| SECTIONS.contains(&f.ie.id))
                .map(|f| (f.ie.id, f.max_octets))
                .collect(),
            keys,
            swaps,
            order,
            firsts,
            protocol_offset,
            options: ExtractOptions {
                ipv4_map_ipv6: layout.ipv4_map_ipv6,
                icmp_type_code_as_destination_transport_port: layout
                    .icmp_type_code_as_destination_transport_port,
            },
            octet_limit,
            packet_limit,
            octet_watermark: watermark(octet_limit, layout.counter_watermark),
            packet_watermark: watermark(packet_limit, layout.counter_watermark),
            zero_missing_keys: layout.zero_missing_keys,
            softflowd_keys: layout.softflowd_keys,
        }
    }
}

/// The flow table of a Cache with a Layout.
///
/// A `Bi` table keeps both directions of a conversation in one flow.  The side of a packet is
/// decided by comparing the values of the directional Key Fields, so one lookup is enough: the
/// side 0 is the one with the lower value (design 4.2.1).  The flow remembers which side the
/// first packet was on, and the export orients the record by it.
#[derive(Debug)]
pub struct LayoutFlowTable {
    plan: Plan,
    pub flows: HashMap<Arc<[u8]>, LayoutFlow>,
    pub expiries: ExpiryQueue<Arc<[u8]>>,
    /// The flows that were expired while a packet was counted, and wait for the next scan.
    pub pending: Vec<LayoutFlow>,
    pub stats: LayoutStats,
    next_flow_seq: u64,
    /// The frame of the packet being counted (`immediateCache`).
    frame: Vec<u8>,
    frame_linktype: i32,
    frame_length: u16,
    /// When the flows of a `permanentCache` are reported next, in seconds.
    next_export: Option<u32>,
    /// The key that last took each slot, only with `flowLookup` hash.
    slots: Option<HashMap<u32, Arc<[u8]>>>,
}

impl LayoutFlowTable {
    pub fn new(layout: &Layout) -> Self {
        LayoutFlowTable {
            plan: Plan::new(layout),
            flows: HashMap::new(),
            expiries: ExpiryQueue::new(),
            pending: Vec::new(),
            stats: LayoutStats::default(),
            next_flow_seq: 1,
            next_export: None,
            frame: Vec::new(),
            frame_linktype: 0,
            frame_length: 0,
            slots: None,
        }
    }

    /// `tree` and `hash-tree` are the same here, as the map resolves its own collisions.
    pub fn set_flow_lookup(&mut self, mode: FlowLookupMode) {
        // A collision would expire a flow, which a permanentCache does not do.
        let slots = mode == FlowLookupMode::Hash && self.plan.export_interval.is_none();
        self.slots = slots.then(HashMap::new);
    }

    /// Gives the slot of a new flow to `key`, and expires the flow that held it.
    fn take_slot(&mut self, key: &Arc<[u8]>, max_flows: u32) {
        let Some(slots) = self.slots.as_mut() else {
            return;
        };
        let mut hasher = FlowHasher::with_seed(0);
        hasher.write(key);
        let mask = slot_count(FlowLookupMode::Hash, max_flows) - 1;
        if let Some(old) = slots.insert(hasher.finish() as u32 & mask, Arc::clone(key))
            && old != *key
        {
            self.expire_now(&old, ExpiryReason::Collision);
        }
    }

    pub fn mode(&self) -> TableMode {
        self.plan.mode
    }

    /// The protocolIdentifier of a flow, when it is a key field of the Layout.
    pub fn protocol_of(&self, flow: &LayoutFlow) -> Option<u8> {
        self.plan.protocol_offset.map(|offset| flow.key[offset])
    }

    /// Deletes every flow without exporting it (the statistics are kept).
    pub fn clear(&mut self) {
        self.flows.clear();
        self.expiries.clear();
        self.pending.clear();
        if let Some(slots) = self.slots.as_mut() {
            slots.clear();
        }
    }

    /// The Information Element of each place of `LayoutFlow::first`.
    pub fn firsts(&self) -> &[u16] {
        &self.plan.firsts
    }

    /// Which side of a `Bi` table the packet is on: 1 when the source is the higher one.
    fn side_of(&self, values: &[Value]) -> usize {
        for &(source, destination) in &self.plan.order {
            match values[source].cmp(&values[destination]) {
                std::cmp::Ordering::Less => return 0,
                std::cmp::Ordering::Greater => return 1,
                std::cmp::Ordering::Equal => {}
            }
        }
        0
    }

    /// Counts a packet of `octets` octets in the flow it belongs to.
    pub fn process(
        &mut self,
        packet: &ParsedPacket,
        octets: u32,
        param: &FlowTrackParameters,
    ) -> Outcome {
        if self.plan.immediate {
            return self.report(packet, octets, param);
        }
        let mut values = Vec::with_capacity(self.plan.keys.len());
        for &id in &self.plan.keys {
            let found = if INTERFACES.contains(&id) {
                Some(Value::U32(param.input_interface.unwrap_or(0)))
            } else {
                extract_with(id, packet, self.plan.options)
            };
            let value = match found {
                Some(v) => v,
                None => {
                    if self.plan.zero_missing_keys {
                        crate::cache::layout::extract::zero_value(id)
                    } else {
                        self.stats.not_matching += 1;
                        return Outcome::NotMatching;
                    }
                }
            };
            values.push(value);
        }
        let octets = u64::from(octets);
        if octets > self.plan.octet_limit || self.plan.packet_limit == 0 {
            self.stats.too_large += 1;
            return Outcome::TooLarge;
        }
        let side = if self.plan.mode == TableMode::Bi {
            self.side_of(&values)
        } else {
            0
        };
        if side == 1 {
            for &(a, b) in &self.plan.swaps {
                values.swap(a, b);
            }
        }
        let mut bytes = Vec::with_capacity(32);
        for value in &values {
            value.write(&mut bytes);
        }
        // After the keys of the Layout, where the export does not read.
        if self.plan.softflowd_keys {
            let labels = &packet.mpls_labels[..packet.mpls_labels.len().min(10)];
            bytes.push(labels.len() as u8);
            for label in labels {
                bytes.extend_from_slice(&label.to_be_bytes());
            }
        }

        // A counter must not overflow its field: the flow is expired as it is, and this packet
        // starts a new one.
        let overflows = self.flows.get(bytes.as_slice()).is_some_and(|flow| {
            flow.octets[side]
                .checked_add(octets)
                .is_none_or(|sum| sum > self.plan.octet_limit)
                || flow.packets[side] >= self.plan.packet_limit
        });
        if overflows {
            self.counters_are_full(&bytes);
        }
        if let Some(interval) = self.plan.export_interval {
            if self.flows.len() >= param.max_flows as usize
                && !self.flows.contains_key(bytes.as_slice())
            {
                if self.stats.not_created == 0 {
                    log::warn!(
                        "permanentCache is full ({} flows): new flows are not measured",
                        param.max_flows
                    );
                }
                self.stats.not_created += 1;
                return Outcome::Full;
            }
            self.next_export
                .get_or_insert_with(|| current_sec(param).saturating_add(interval));
        }

        let key: Arc<[u8]> = match self.flows.get_key_value(bytes.as_slice()) {
            Some((key, _)) => Arc::clone(key),
            None => {
                let format_mac = |mac: &[u8; 6]| {
                    if param.track_level >= TrackLevel::FullVlanEther {
                        format!(
                            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
                        )
                    } else {
                        "00:00:00:00:00:00".to_string()
                    }
                };
                log::debug!(
                    "ADD FLOW seq:{} [{}]:{} <> [{}]:{} proto:{} vlan>:{} vlan<:{}  ether:{} <> {} ",
                    self.next_flow_seq,
                    packet.src_ip,
                    packet.src_port,
                    packet.dst_ip,
                    packet.dst_port,
                    packet.protocol,
                    packet.outer_vlan_id.unwrap_or(packet.vlan_id),
                    packet.vlan_id,
                    format_mac(&packet.src_mac),
                    format_mac(&packet.dst_mac),
                );
                let key: Arc<[u8]> = Arc::from(bytes);
                let endpoints = self.plan.softflowd_keys.then(|| {
                    let (key, ndx) = FlowKey::canonical(
                        packet.af,
                        packet.protocol,
                        packet.src_ip,
                        packet.dst_ip,
                        packet.src_port,
                        packet.dst_port,
                        packet.vlan_id,
                        0, // outbound vlan
                        packet.src_mac,
                        packet.dst_mac,
                        &packet.mpls_labels,
                        param.track_level,
                    );
                    let mut flow_label = [0, 0];
                    flow_label[ndx] = packet.ip6_flowlabel;
                    Box::new(Endpoints { key, flow_label })
                });
                self.take_slot(&key, param.max_flows);
                self.flows.insert(
                    Arc::clone(&key),
                    LayoutFlow {
                        key: Arc::clone(&key),
                        flow_seq: self.next_flow_seq,
                        flow_start: packet.timestamp,
                        flow_last: packet.timestamp,
                        octets: [0, 0],
                        packets: [0, 0],
                        tcp_flags: [0, 0],
                        first: [
                            vec![None; self.plan.firsts.len()],
                            vec![None; self.plan.firsts.len()],
                        ],
                        interface: param.input_interface,
                        report: None,
                        initiator: side as u8,
                        expiry_key: None,
                        expiry_reason: ExpiryReason::General,
                        flow_end_reason: FLOW_END_REASON_IDLE_TIMEOUT,
                        endpoints,
                    },
                );
                self.next_flow_seq += 1;
                self.stats.flows_created += 1;
                key
            }
        };

        let flow = self.flows.get_mut(&*key).expect("the flow was just made");
        // The values of the first packet stay when the counters of a permanentCache are
        // reported and set to 0.
        if flow.packets[side] == 0
            && (self.plan.export_interval.is_none() || flow.first[side].iter().all(Option::is_none))
        {
            for (place, &id) in self.plan.firsts.iter().enumerate() {
                flow.first[side][place] = extract_with(id, packet, self.plan.options);
            }
        }
        flow.flow_last = packet.timestamp;
        flow.octets[side] += octets;
        flow.packets[side] += 1;
        if let Some(Value::U16(flags)) = extract(6, packet) {
            flow.tcp_flags[side] |= flags;
        }
        let over_watermark = flow.octets[side] > self.plan.octet_watermark
            || flow.packets[side] > self.plan.packet_watermark;
        self.stats.packets += 1;
        // Above the watermark the flow is expired with this packet in it.
        if over_watermark {
            self.counters_are_full(&key);
        } else if self.plan.export_interval.is_none() {
            self.update_expiry(&key, param);
        }
        Outcome::Counted
    }

    /// Whether `set_frame()` is to be called for each packet.
    pub fn needs_frame(&self) -> bool {
        self.plan.immediate
    }

    /// The captured frame of the packet that `process()` counts next, and its length on the
    /// wire.
    pub fn set_frame(&mut self, linktype: i32, frame: &[u8], length: u32) {
        self.frame.clear();
        self.frame.extend_from_slice(frame);
        self.frame_linktype = linktype;
        self.frame_length = u16::try_from(length).unwrap_or(u16::MAX);
    }

    fn packet_report(&self, param: &FlowTrackParameters) -> PacketReport {
        let frame = self.frame.as_slice();
        let (mut header, mut payload): (&[u8], &[u8]) = (&[], &[]);
        let mut ip_end = frame.len();
        if let Some(at) = ip_header_offset(self.frame_linktype, frame) {
            let ip = &frame[at..];
            let half = |at: usize| {
                ip.get(at..at + 2)
                    .map_or(0, |b| usize::from(u16::from_be_bytes([b[0], b[1]])))
            };
            // The length of the IP packet leaves out the padding of the frame.
            let (start, end) = if ip[0] >> 4 == 4 {
                (usize::from(ip[0] & 0x0f) * 4, half(2))
            } else {
                (40, 40 + half(4))
            };
            header = &ip[..end.clamp(start, ip.len().max(start)).min(ip.len())];
            payload = header.get(start..).unwrap_or_default();
            ip_end = at + header.len();
        }
        let (mut stack, mut below_stack): (&[u8], &[u8]) = (&[], &[]);
        if let Some(at) = mpls_stack_offset(self.frame_linktype, frame) {
            // The padding after an IP packet is not a part of it; where the packet under the
            // labels is not IP, its end is not known.
            stack = frame.get(at..ip_end.max(at)).unwrap_or_default();
            // A stack that is cut before its bottom has no payload.
            let labels = stack.chunks_exact(4).position(|label| label[2] & 1 != 0);
            below_stack = labels
                .and_then(|bottom| stack.get((bottom + 1) * 4..))
                .unwrap_or_default();
        }
        let cut = |section: &[u8], id: u16| {
            let max = self.plan.section_octets(id);
            section[..section.len().min(max)].to_vec()
        };
        PacketReport {
            ip_header: cut(header, 313),
            ip_payload: cut(payload, 314),
            mpls_stack: cut(stack, 316),
            mpls_payload: cut(below_stack, 317),
            frame: cut(frame, 315),
            frame_size: self.frame_length,
            selection_sequence: param.selection_sequence,
            digests: param.digests.clone(),
        }
    }

    /// Makes the record of one packet (`immediateCache`): it is not put in the table but
    /// waits for the next scan, which exports it.
    fn report(
        &mut self,
        packet: &ParsedPacket,
        octets: u32,
        param: &FlowTrackParameters,
    ) -> Outcome {
        let octets = u64::from(octets);
        if octets > self.plan.octet_limit || self.plan.packet_limit == 0 {
            self.stats.too_large += 1;
            return Outcome::TooLarge;
        }
        let values = |id: &u16| extract_with(*id, packet, self.plan.options);
        let tcp_flags = match extract(6, packet) {
            Some(Value::U16(flags)) => flags,
            _ => 0,
        };
        self.pending.push(LayoutFlow {
            key: Arc::from([]),
            flow_seq: self.next_flow_seq,
            flow_start: packet.timestamp,
            flow_last: packet.timestamp,
            octets: [octets, 0],
            packets: [1, 0],
            tcp_flags: [tcp_flags, 0],
            first: [
                self.plan.firsts.iter().map(values).collect(),
                vec![None; self.plan.firsts.len()],
            ],
            interface: param.input_interface,
            report: Some(Box::new(self.packet_report(param))),
            initiator: 0,
            expiry_key: None,
            expiry_reason: ExpiryReason::General,
            flow_end_reason: FLOW_END_REASON_END_OF_FLOW,
            endpoints: None,
        });
        self.next_flow_seq += 1;
        self.stats.packets += 1;
        self.stats.flows_created += 1;
        self.stats.flows_expired += 1;
        self.stats.expired[ExpiryReason::General as usize] += 1;
        Outcome::Counted
    }

    /// A counter of the flow of `key` cannot take more: the flow is expired, or in a
    /// `permanentCache` reported now.
    fn counters_are_full(&mut self, key: &[u8]) {
        if self.plan.export_interval.is_none() {
            self.expire_now(key, ExpiryReason::OverBytes);
        } else if let Some(flow) = self.flows.get_mut(key) {
            self.pending.push(report_of(flow));
            self.stats.flows_expired += 1;
            self.stats.expired[ExpiryReason::OverBytes as usize] += 1;
        }
    }

    /// The Flow Records of a `permanentCache` at `now_sec`: of the flows that have packets
    /// since their last record.  With `ExpireMode::All` the flows are removed.
    fn scan_permanent(&mut self, mode: ExpireMode, now_sec: u32, interval: u32) -> Vec<LayoutFlow> {
        let mut out = std::mem::take(&mut self.pending);
        let flush = mode == ExpireMode::All;
        if !flush && self.next_export.is_none_or(|next| now_sec < next) {
            return out;
        }
        let waiting = out.len();
        for flow in self.flows.values_mut() {
            if flow.packets != [0, 0] {
                out.push(report_of(flow));
            }
        }
        // The order of the map is random.
        out[waiting..].sort_by_key(|flow| flow.flow_seq);
        let reason = if flush {
            ExpiryReason::Flush
        } else {
            ExpiryReason::General
        };
        for flow in &mut out[waiting..] {
            flow.expiry_reason = reason;
        }
        self.stats.flows_expired += (out.len() - waiting) as u64;
        self.stats.expired[reason as usize] += (out.len() - waiting) as u64;
        if flush {
            self.flows.clear();
            self.next_export = None;
        } else {
            self.next_export = Some(now_sec.saturating_add(interval));
        }
        out
    }

    /// Expires the flow of `key` at once, if the table holds it, for lack of resources: the
    /// size of its counters, or its slot.
    fn expire_now(&mut self, key: &[u8], reason: ExpiryReason) {
        let Some(mut flow) = self.flows.remove(key) else {
            return;
        };
        if let Some(expiry) = flow.expiry_key.take() {
            self.expiries.remove(&expiry);
        }
        flow.expiry_reason = reason;
        flow.flow_end_reason = FLOW_END_REASON_LACK_OF_RESOURCE;
        self.stats.flows_expired += 1;
        self.stats.expired[reason as usize] += 1;
        self.pending.push(flow);
    }

    /// Takes the flows that are expired at `now_sec` in `mode` out of the table.
    ///
    /// The flows that were expired while a packet was counted come first, then the flows of the
    /// queue in the order of their events.  A flow that has lived as long as the maximum
    /// lifetime is counted as such (its flowEndReason is not changed), and with
    /// `ExpireMode::All` every flow is counted as flushed.
    ///
    /// Original: `scan_expiries()` in `expire.rs`
    pub fn scan(
        &mut self,
        mode: ExpireMode,
        now_sec: u32,
        param: &FlowTrackParameters,
    ) -> Vec<LayoutFlow> {
        if let Some(interval) = self.plan.export_interval {
            return self.scan_permanent(mode, now_sec, interval);
        }
        let mut out = std::mem::take(&mut self.pending);
        while let Some((_, key)) = self.expiries.pop_expired(mode, now_sec) {
            let Some(mut flow) = self.flows.remove(&*key) else {
                continue;
            };
            flow.expiry_key = None;
            let lifetime = flow.flow_last.tv_sec - flow.flow_start.tv_sec;
            if param.maximum_lifetime != 0 && lifetime as i32 >= param.maximum_lifetime {
                flow.expiry_reason = ExpiryReason::MaxLife;
            }
            if mode == ExpireMode::All {
                flow.expiry_reason = ExpiryReason::Flush;
            }
            self.stats.flows_expired += 1;
            self.stats.expired[flow.expiry_reason as usize] += 1;
            out.push(flow);
        }
        out
    }

    /// Makes the `count` flows that expire first due at once, so that the next scan takes
    /// them.  Returns how many were made due (fewer than `count` when there are fewer flows).
    ///
    /// As `force_expire()` of `expire.rs`, flowEndReason becomes 5 (lack of resources) only with
    /// `report_lack_of_resources` (`--config` sets it).
    ///
    /// Original: `force_expire()` in `expire.rs`
    pub fn force_expire(&mut self, count: usize, param: &FlowTrackParameters) -> usize {
        let moved = self.expiries.force_first(count);
        for (_, new, key) in &moved {
            if let Some(flow) = self.flows.get_mut(&**key) {
                flow.expiry_key = Some(*new);
                flow.expiry_reason = ExpiryReason::Overflows;
                if param.report_lack_of_resources {
                    flow.flow_end_reason = FLOW_END_REASON_LACK_OF_RESOURCE;
                }
            }
        }
        self.stats.flows_force_expired += moved.len() as u64;
        moved.len()
    }

    /// One round of the expiry over `max_flows`: takes the expired flows out, and forces the
    /// oldest flows over the limit to expire.  True when another round is needed.
    ///
    /// Original: `expire_over_limit()` in `expire.rs`
    pub fn scan_over_limit(
        &mut self,
        mode: ExpireMode,
        now_sec: u32,
        param: &FlowTrackParameters,
    ) -> (Vec<LayoutFlow>, bool) {
        let flows = self.scan(mode, now_sec, param);
        let max = param.max_flows as usize;
        let again = self.flows.len() > max && self.force_expire(self.flows.len() - max, param) > 0;
        (flows, again)
    }

    /// Lowers the limits of the counters to `limit`, the largest value of a counter of the export
    /// format, and the watermarks with them.
    pub fn cap_counters(&mut self, limit: u64, percent: u8) {
        let plan = &mut self.plan;
        plan.octet_limit = plan.octet_limit.min(limit);
        plan.packet_limit = plan.packet_limit.min(limit);
        plan.octet_watermark = watermark(plan.octet_limit, percent);
        plan.packet_watermark = watermark(plan.packet_limit, percent);
    }

    /// The time in milliseconds until the first flow is due (see `ExpiryQueue::next_expire`).
    ///
    /// Original: `next_expire()` in `expire.rs`
    pub fn next_expire(&self, now_sec: u32, param: &FlowTrackParameters) -> Option<u64> {
        // A Packet Report is not held.
        if (self.plan.immediate || self.plan.export_interval.is_some()) && !self.pending.is_empty()
        {
            return Some(0);
        }
        if self.plan.export_interval.is_some() {
            return self
                .next_export
                .map(|next| u64::from(next.saturating_sub(now_sec)) * 1000);
        }
        self.expiries.next_expire(now_sec, param.expiry_interval)
    }

    /// Works out when the flow expires, as `update_flow_expiry()` of `expire.rs` does, and moves
    /// its event in the queue.
    ///
    /// The timeouts of a protocol, and the end of a TCP connection, are used only when
    /// protocolIdentifier is a key field: otherwise the protocol of a flow is not known, and
    /// the general timeout and the maximum lifetime are the only ones.
    fn update_expiry(&mut self, key: &Arc<[u8]>, param: &FlowTrackParameters) {
        let protocol = self.plan.protocol_offset.map(|offset| key[offset]);
        let mode = self.plan.mode;
        let Some(flow) = self.flows.get_mut(&**key) else {
            return;
        };
        let last = flow.flow_last.tv_sec as u32;
        let start = flow.flow_start.tv_sec as u32;
        let mut expires_at = last + param.general_timeout as u32;
        let mut reason = ExpiryReason::General;
        flow.flow_end_reason = FLOW_END_REASON_IDLE_TIMEOUT;
        if param.maximum_lifetime != 0
            && (flow.flow_last.tv_sec - flow.flow_start.tv_sec) as i32 > param.maximum_lifetime
        {
            expires_at = 0;
            reason = ExpiryReason::MaxLife;
            flow.flow_end_reason = FLOW_END_REASON_ACTIVE_TIMEOUT;
        } else if protocol == Some(IPPROTO_TCP) {
            let rst = (flow.tcp_flags[0] | flow.tcp_flags[1]) & TCP_RST != 0;
            // A `Bi` flow waits for the FIN of both sides; a `Uni` flow sees one direction, so
            // its own FIN is the end.
            let fin = if mode == TableMode::Bi {
                flow.tcp_flags[0] & flow.tcp_flags[1] & TCP_FIN != 0
            } else {
                flow.tcp_flags[0] & TCP_FIN != 0
            };
            if rst && param.tcp_rst_timeout > 0 {
                expires_at = last + param.tcp_rst_timeout as u32;
                reason = ExpiryReason::TcpRst;
                flow.flow_end_reason = FLOW_END_REASON_END_OF_FLOW;
            } else if fin && param.tcp_fin_timeout > 0 {
                expires_at = last + param.tcp_fin_timeout as u32;
                reason = ExpiryReason::TcpFin;
                flow.flow_end_reason = FLOW_END_REASON_END_OF_FLOW;
            } else if param.tcp_timeout > 0 {
                expires_at = last + param.tcp_timeout as u32;
                reason = ExpiryReason::Tcp;
            }
        } else if protocol == Some(IPPROTO_UDP) && param.udp_timeout > 0 {
            expires_at = last + param.udp_timeout as u32;
            reason = ExpiryReason::Udp;
        } else if matches!(protocol, Some(IPPROTO_ICMP | IPPROTO_ICMPV6)) && param.icmp_timeout > 0
        {
            expires_at = last + param.icmp_timeout as u32;
            reason = ExpiryReason::Icmp;
        }
        if param.maximum_lifetime != 0 && expires_at != 0 {
            expires_at = expires_at.min(start + param.maximum_lifetime as u32);
        }

        let new_expiry = ExpiryKey {
            expires_at,
            flow_seq: flow.flow_seq,
        };
        flow.expiry_reason = reason;
        // As `update_flow_expiry()`: an event that has not changed stays where it is.
        if flow.expiry_key == Some(new_expiry) {
            return;
        }
        if let Some(old) = flow.expiry_key.replace(new_expiry) {
            self.expiries.remove(&old);
        }
        self.expiries.insert(new_expiry, Arc::clone(key));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::layout::compile::{FieldSpec, REVERSE_ENTERPRISE_NUMBER, compile};
    use crate::cache::layout::preset::{PresetOptions, preset_layout};
    use crate::common::TrackLevel;

    const AF_INET: u16 = 2;
    const AF_INET6: u16 = 10;

    fn field(name: &str, ie_name: &str, key: bool) -> FieldSpec {
        FieldSpec {
            name: name.to_string(),
            ie_name: Some(ie_name.to_string()),
            is_flow_key: key,
            ..Default::default()
        }
    }

    fn reverse(name: &str, ie_name: &str) -> FieldSpec {
        FieldSpec {
            enterprise_number: Some(REVERSE_ENTERPRISE_NUMBER),
            ..field(name, ie_name, false)
        }
    }

    fn sized(mut spec: FieldSpec, length: u16) -> FieldSpec {
        spec.length = Some(length);
        spec
    }

    /// The five-tuple as the key, the counters, and the type of service of the first packet.
    fn uni_specs() -> Vec<FieldSpec> {
        vec![
            field("proto", "protocolIdentifier", true),
            field("sip", "sourceIPv4Address", true),
            field("dip", "destinationIPv4Address", true),
            field("sport", "sourceTransportPort", true),
            field("dport", "destinationTransportPort", true),
            field("octets", "octetDeltaCount", false),
            field("packets", "packetDeltaCount", false),
            field("tos", "ipClassOfService", false),
            field("flags", "tcpControlBits", false),
        ]
    }

    fn bi_specs() -> Vec<FieldSpec> {
        let mut specs = uni_specs();
        specs.push(reverse("roctets", "octetDeltaCount"));
        specs.push(reverse("rpackets", "packetDeltaCount"));
        specs.push(reverse("rflags", "tcpControlBits"));
        specs
    }

    fn table(specs: &[FieldSpec]) -> LayoutFlowTable {
        LayoutFlowTable::new(
            &compile(specs, crate::cache::layout::compile::mode_by_reverse(specs))
                .expect("the Layout is valid"),
        )
    }

    /// A table with `counterWatermark`.
    fn watermarked_table(specs: &[FieldSpec], percent: u8) -> LayoutFlowTable {
        let mut layout =
            compile(specs, crate::cache::layout::compile::mode_by_reverse(specs)).unwrap();
        layout.counter_watermark = percent;
        LayoutFlowTable::new(&layout)
    }

    /// A table that expires a flow only when a counter would overflow.
    fn exact_table(specs: &[FieldSpec]) -> LayoutFlowTable {
        watermarked_table(specs, 100)
    }

    fn all_over_limit(
        t: &mut LayoutFlowTable,
        now: u32,
        p: &FlowTrackParameters,
    ) -> Vec<LayoutFlow> {
        let mut out = Vec::new();
        loop {
            let (flows, again) = t.scan_over_limit(ExpireMode::Normal, now, p);
            out.extend(flows);
            if !again {
                return out;
            }
        }
    }

    #[test]
    fn the_counters_of_netflow_v5_expire_before_32_bits() {
        let mut t = table(&uni_specs_with_octets(8));
        t.cap_counters(u64::from(u32::MAX), 99);
        t.process(&tcp(A, B, 0, 1), 1, &param());
        let key = Arc::clone(&only_flow(&t).key);
        t.flows.get_mut(&*key).unwrap().octets[0] = 4_252_017_623;
        t.process(&tcp(A, B, 0, 2), 1, &param());
        assert_eq!(t.pending[0].octets[0], 4_252_017_624);
    }

    fn param() -> FlowTrackParameters {
        FlowTrackParameters {
            general_timeout: 3600,
            tcp_timeout: 3600,
            tcp_rst_timeout: 120,
            tcp_fin_timeout: 300,
            udp_timeout: 300,
            icmp_timeout: 300,
            maximum_lifetime: 0,
            ..Default::default()
        }
    }

    fn packet(
        protocol: u8,
        src: (&str, u16),
        dst: (&str, u16),
        tcp_flags: u8,
        secs: i64,
    ) -> ParsedPacket {
        ParsedPacket {
            af: AF_INET,
            protocol,
            src_ip: src.0.parse().unwrap(),
            dst_ip: dst.0.parse().unwrap(),
            src_port: src.1,
            dst_port: dst.1,
            has_ports: true,
            tcp_flags,
            tos: 0,
            timestamp: TimeVal {
                tv_sec: secs,
                tv_usec: 0,
            },
            ..Default::default()
        }
    }

    fn tcp(src: (&str, u16), dst: (&str, u16), flags: u8, secs: i64) -> ParsedPacket {
        packet(6, src, dst, flags, secs)
    }

    /// The table and the queue hold the same flows, and each flow knows its event.
    fn consistent(table: &LayoutFlowTable) {
        assert_eq!(table.flows.len(), table.expiries.len());
        for flow in table.flows.values() {
            let expiry = flow.expiry_key.expect("a flow has an event");
            assert_eq!(expiry.flow_seq, flow.flow_seq);
        }
    }

    fn only_flow(table: &LayoutFlowTable) -> &LayoutFlow {
        assert_eq!(table.flows.len(), 1);
        table.flows.values().next().unwrap()
    }

    const A: (&str, u16) = ("10.0.0.1", 1234);
    const B: (&str, u16) = ("10.0.0.2", 80);

    #[test]
    fn the_packets_of_a_flow_are_added() {
        let mut t = table(&uni_specs());
        let first = ParsedPacket {
            tos: 0x10,
            ..tcp(A, B, 0x02, 100)
        };
        let second = ParsedPacket {
            tos: 0x20,
            ..tcp(A, B, 0x10, 105)
        };
        assert_eq!(t.process(&first, 60, &param()), Outcome::Counted);
        assert_eq!(t.process(&second, 1500, &param()), Outcome::Counted);
        consistent(&t);
        let flow = only_flow(&t);
        assert_eq!(flow.octets, [1560, 0]);
        assert_eq!(flow.packets, [2, 0]);
        assert_eq!(flow.tcp_flags, [0x12, 0]);
        assert_eq!((flow.flow_start.tv_sec, flow.flow_last.tv_sec), (100, 105));
        // The value of the first packet, not of the last.
        assert_eq!(t.firsts(), [5]);
        assert_eq!(flow.first[0], [Some(Value::U8(0x10))]);
        assert_eq!(flow.initiator, 0);
        assert_eq!((t.stats.packets, t.stats.flows_created), (2, 1));
    }

    #[test]
    fn a_different_key_is_a_different_flow() {
        let mut t = table(&uni_specs());
        t.process(&tcp(A, B, 0, 1), 60, &param());
        t.process(&tcp(("10.0.0.1", 1235), B, 0, 1), 60, &param());
        t.process(&packet(17, A, B, 0, 1), 60, &param());
        // The other direction is another flow in a `Uni` table.
        t.process(&tcp(B, A, 0, 1), 60, &param());
        assert_eq!(t.flows.len(), 4);
        consistent(&t);
    }

    #[test]
    fn a_packet_without_a_value_of_a_key_is_not_measured() {
        let mut t = table(&uni_specs());
        let v6 = ParsedPacket {
            af: AF_INET6,
            ..tcp(A, B, 0, 1)
        };
        assert_eq!(t.process(&v6, 60, &param()), Outcome::NotMatching);
        let no_ports = ParsedPacket {
            has_ports: false,
            ..tcp(A, B, 0, 1)
        };
        assert_eq!(t.process(&no_ports, 60, &param()), Outcome::NotMatching);
        assert!(t.flows.is_empty() && t.expiries.is_empty());
        assert_eq!((t.stats.not_matching, t.stats.packets), (2, 0));
    }

    #[test]
    fn a_layout_without_a_key_is_one_flow() {
        let mut t = table(&[field("octets", "octetDeltaCount", false)]);
        t.process(&tcp(A, B, 0, 1), 100, &param());
        t.process(&packet(17, B, A, 0, 2), 200, &param());
        assert_eq!(only_flow(&t).octets, [300, 0]);
        assert!(only_flow(&t).key.is_empty());
    }

    #[test]
    fn both_directions_are_one_flow_in_a_bi_table() {
        let mut t = table(&bi_specs());
        assert_eq!(t.mode(), TableMode::Bi);
        // The side 0 is the lower address, whichever sends first.
        t.process(&tcp(A, B, 0x02, 1), 60, &param());
        t.process(&tcp(B, A, 0x12, 2), 100, &param());
        t.process(&tcp(A, B, 0x10, 3), 40, &param());
        consistent(&t);
        let flow = only_flow(&t);
        assert_eq!(flow.octets, [100, 100]);
        assert_eq!(flow.packets, [2, 1]);
        assert_eq!(flow.tcp_flags, [0x12, 0x12]);
        assert_eq!(flow.initiator, 0);
        // The key holds the side 0 first: 10.0.0.1:1234 and then 10.0.0.2:80.
        let mut expected = vec![6, 10, 0, 0, 1, 10, 0, 0, 2];
        expected.extend(1234u16.to_be_bytes());
        expected.extend(80u16.to_be_bytes());
        assert_eq!(&*flow.key, expected.as_slice());
    }

    #[test]
    fn the_initiator_is_the_side_of_the_first_packet() {
        let mut t = table(&bi_specs());
        t.process(&tcp(B, A, 0x02, 1), 60, &param());
        t.process(&tcp(A, B, 0x12, 2), 100, &param());
        let flow = only_flow(&t);
        // The packets of B, the higher side, are on the side 1, and B sent first.
        assert_eq!(flow.initiator, 1);
        assert_eq!(flow.octets, [100, 60]);
        assert_eq!(flow.first[1].len(), 1);
    }

    #[test]
    fn the_ports_decide_when_the_addresses_are_equal() {
        let mut t = table(&bi_specs());
        let low = ("10.0.0.1", 1000);
        let high = ("10.0.0.1", 2000);
        t.process(&tcp(high, low, 0, 1), 10, &param());
        t.process(&tcp(low, high, 0, 2), 20, &param());
        let flow = only_flow(&t);
        // The lower port is the side 0.
        assert_eq!(flow.octets, [20, 10]);
        assert_eq!(flow.initiator, 1);
        // Equal at both ends: the source is the side 0 for every packet.
        let mut t = table(&bi_specs());
        t.process(&tcp(low, low, 0, 1), 10, &param());
        t.process(&tcp(low, low, 0, 2), 20, &param());
        assert_eq!(only_flow(&t).octets, [30, 0]);
    }

    #[test]
    fn a_non_key_value_is_the_one_of_the_first_packet_of_each_side() {
        let mut specs = bi_specs();
        specs.push(reverse("rtos", "ipClassOfService"));
        let mut t = table(&specs);
        let a = |tos, secs| ParsedPacket {
            tos,
            ..tcp(A, B, 0, secs)
        };
        let b = |tos, secs| ParsedPacket {
            tos,
            ..tcp(B, A, 0, secs)
        };
        t.process(&a(1, 1), 10, &param());
        t.process(&a(2, 2), 10, &param());
        t.process(&b(7, 3), 10, &param());
        t.process(&b(8, 4), 10, &param());
        let flow = only_flow(&t);
        assert_eq!(flow.first[0], [Some(Value::U8(1))]);
        assert_eq!(flow.first[1], [Some(Value::U8(7))]);
    }

    #[test]
    fn a_counter_that_would_overflow_expires_the_flow_before_the_packet() {
        // The octets are in one octet: 255 is the largest.
        let mut specs = uni_specs();
        specs[5] = sized(field("octets", "octetDeltaCount", false), 1);
        let mut t = exact_table(&specs);
        t.process(&tcp(A, B, 0, 1), 100, &param());
        t.process(&tcp(A, B, 0, 2), 155, &param());
        // 255 exactly fits.
        assert!(t.pending.is_empty());
        assert_eq!(only_flow(&t).octets, [255, 0]);
        let seq = only_flow(&t).flow_seq;
        t.process(&tcp(A, B, 0, 3), 1, &param());
        consistent(&t);
        // The flow as it was is expired, and the packet is in a new flow.
        assert_eq!(t.pending.len(), 1);
        let old = &t.pending[0];
        assert_eq!((old.octets, old.packets), ([255, 0], [2, 0]));
        assert_eq!(old.expiry_reason, ExpiryReason::OverBytes);
        assert_eq!(old.flow_end_reason, FLOW_END_REASON_LACK_OF_RESOURCE);
        assert_eq!(old.flow_seq, seq);
        let new = only_flow(&t);
        assert_eq!((new.octets, new.packets), ([1, 0], [1, 0]));
        assert_ne!(new.flow_seq, seq);
        assert_eq!(new.flow_start.tv_sec, 3);
        assert_eq!(t.stats.expired[ExpiryReason::OverBytes as usize], 1);
    }

    #[test]
    fn a_packet_that_cannot_be_held_is_not_measured() {
        let mut specs = uni_specs();
        specs[5] = sized(field("octets", "octetDeltaCount", false), 1);
        let mut t = table(&specs);
        assert_eq!(
            t.process(&tcp(A, B, 0, 1), 256, &param()),
            Outcome::TooLarge
        );
        assert!(t.flows.is_empty());
        assert_eq!(t.stats.too_large, 1);
        assert_eq!(t.process(&tcp(A, B, 0, 1), 255, &param()), Outcome::Counted);
    }

    #[test]
    fn the_packets_are_counted_up_to_the_limit_of_their_field() {
        let mut specs = uni_specs();
        specs[6] = sized(field("packets", "packetDeltaCount", false), 1);
        let mut t = exact_table(&specs);
        for secs in 0..255 {
            t.process(&tcp(A, B, 0, secs), 1, &param());
        }
        assert!(t.pending.is_empty());
        assert_eq!(only_flow(&t).packets, [255, 0]);
        t.process(&tcp(A, B, 0, 255), 1, &param());
        assert_eq!(t.pending.len(), 1);
        assert_eq!(only_flow(&t).packets, [1, 0]);
    }

    #[test]
    fn a_counter_does_not_wrap_at_the_size_of_the_largest_field() {
        let mut t = exact_table(&uni_specs());
        t.process(&tcp(A, B, 0, 1), 10, &param());
        let key = Arc::clone(&only_flow(&t).key);
        // The largest value that eight octets hold, less 5.
        t.flows.get_mut(&*key).unwrap().octets[0] = u64::MAX - 5;
        t.process(&tcp(A, B, 0, 2), 5, &param());
        assert!(t.pending.is_empty());
        assert_eq!(only_flow(&t).octets[0], u64::MAX);
        t.process(&tcp(A, B, 0, 3), 1, &param());
        assert_eq!(t.pending.len(), 1);
        assert_eq!(t.pending[0].octets[0], u64::MAX);
    }

    #[test]
    fn the_limit_is_the_smaller_of_the_forward_and_the_reverse_field() {
        let mut specs = bi_specs();
        let reverse_octets = specs.iter().position(|s| s.name == "roctets").unwrap();
        specs[reverse_octets] = sized(reverse("roctets", "octetDeltaCount"), 1);
        let mut t = exact_table(&specs);
        // Either side may be the forward one at the export, so both are held to 255.
        assert_eq!(t.process(&tcp(A, B, 0, 1), 255, &param()), Outcome::Counted);
        t.process(&tcp(A, B, 0, 2), 1, &param());
        assert_eq!(t.pending.len(), 1);
    }

    #[test]
    fn every_reduced_size_of_the_octets_expires_the_flow_just_above_its_limit() {
        for length in 1..=8u16 {
            let mut specs = uni_specs();
            specs[5] = sized(field("octets", "octetDeltaCount", false), length);
            let mut t = exact_table(&specs);
            t.process(&tcp(A, B, 0, 1), 1, &param());
            let key = Arc::clone(&only_flow(&t).key);
            t.flows.get_mut(&*key).unwrap().octets[0] = counter_limit(length) - 5;
            t.process(&tcp(A, B, 0, 2), 5, &param());
            assert!(t.pending.is_empty(), "length {length}");
            assert_eq!(only_flow(&t).octets[0], counter_limit(length));
            t.process(&tcp(A, B, 0, 3), 1, &param());
            assert_eq!(t.pending.len(), 1, "length {length}");
            assert_eq!(t.pending[0].octets[0], counter_limit(length));
            assert_eq!(only_flow(&t).octets[0], 1);
        }
    }

    #[test]
    fn the_counter_of_the_second_side_of_a_bi_table_expires_the_flow_too() {
        let mut specs = bi_specs();
        let octets = specs.iter().position(|s| s.name == "octets").unwrap();
        specs[octets] = sized(field("octets", "octetDeltaCount", false), 1);
        let mut t = exact_table(&specs);
        t.process(&tcp(A, B, 0, 1), 1, &param());
        // The reply is on side 1.
        t.process(&tcp(B, A, 0, 2), 255, &param());
        assert!(t.pending.is_empty());
        t.process(&tcp(B, A, 0, 3), 1, &param());
        consistent(&t);
        assert_eq!(t.pending.len(), 1);
        assert_eq!(t.pending[0].octets, [1, 255]);
        let new = only_flow(&t);
        assert_eq!((new.octets, new.initiator), ([0, 1], 1));
    }

    #[test]
    fn a_packet_that_cannot_be_held_leaves_the_flow_of_its_key_as_it_is() {
        let mut specs = uni_specs();
        specs[5] = sized(field("octets", "octetDeltaCount", false), 1);
        let mut t = table(&specs);
        t.process(&tcp(A, B, 0, 1), 100, &param());
        assert_eq!(
            t.process(&tcp(A, B, 0, 2), 256, &param()),
            Outcome::TooLarge
        );
        assert!(t.pending.is_empty());
        assert_eq!(only_flow(&t).octets, [100, 0]);
    }

    fn preset_table(track_level: TrackLevel) -> (LayoutFlowTable, FlowTrackParameters) {
        let layout = preset_layout(&PresetOptions {
            version: 10,
            track_level,
            ..PresetOptions::default()
        })
        .unwrap();
        let param = FlowTrackParameters {
            track_level,
            ..param()
        };
        (LayoutFlowTable::new(&layout), param)
    }

    fn labelled(mut packet: ParsedPacket, labels: &[u32]) -> ParsedPacket {
        packet.mpls_labels = labels.to_vec();
        packet
    }

    #[test]
    fn the_mpls_label_stack_is_a_part_of_the_key_of_the_preset() {
        let (mut t, p) = preset_table(TrackLevel::Full);
        for labels in [&[][..], &[0x640], &[0xc80], &[0x640, 0xc80]] {
            t.process(&labelled(tcp(A, B, 0, 1), labels), 1, &p);
        }
        assert_eq!(t.flows.len(), 4);
        // The other direction with the same labels is the same flow.
        t.process(&labelled(tcp(B, A, 0, 2), &[0x640]), 1, &p);
        assert_eq!(t.flows.len(), 4);
        assert!(t.flows.values().any(|f| f.packets == [1, 1]));
    }

    #[test]
    fn a_layout_that_is_not_the_preset_does_not_key_on_mpls() {
        let mut t = table(&uni_specs());
        t.process(&labelled(tcp(A, B, 0, 1), &[0x640]), 1, &param());
        t.process(&labelled(tcp(A, B, 0, 2), &[0xc80]), 1, &param());
        assert_eq!(t.flows.len(), 1);
        assert!(only_flow(&t).endpoints.is_none());
    }

    #[test]
    fn a_flow_of_the_preset_expires_above_the_default_watermark() {
        let (mut t, p) = preset_table(TrackLevel::Full);
        t.process(&tcp(A, B, 0, 1), 1, &p);
        let key = Arc::clone(&only_flow(&t).key);
        // Above 2^31, where the fixed flow table expires a flow: 99% is higher.
        t.flows.get_mut(&*key).unwrap().octets[0] = 1 << 31;
        t.process(&tcp(A, B, 0, 2), 1, &p);
        assert!(t.pending.is_empty());
        // 99% of 2^32.
        t.flows.get_mut(&*key).unwrap().octets[0] = 4_252_017_623;
        t.process(&tcp(A, B, 0, 3), 1, &p);
        consistent(&t);
        assert_eq!(t.pending[0].octets[0], 4_252_017_624);
        assert!(t.flows.is_empty());
    }

    /// Puts `start` in the octets of a new flow, then counts two packets of one octet.
    fn expiry_at(percent: u8, start: u64) -> LayoutFlowTable {
        let mut t = watermarked_table(&uni_specs_with_octets(4), percent);
        t.process(&tcp(A, B, 0, 1), 1, &param());
        let key = Arc::clone(&only_flow(&t).key);
        t.flows.get_mut(&*key).unwrap().octets[0] = start;
        t.process(&tcp(A, B, 0, 2), 1, &param());
        assert!(t.pending.is_empty(), "the watermark itself stays");
        t.process(&tcp(A, B, 0, 3), 1, &param());
        consistent(&t);
        t
    }

    fn uni_specs_with_octets(length: u16) -> Vec<FieldSpec> {
        let mut specs = uni_specs();
        specs[5] = sized(field("octets", "octetDeltaCount", false), length);
        specs
    }

    #[test]
    fn a_new_flow_takes_the_slot_of_another_only_with_hash() {
        let mut one = param();
        // Two slots.
        one.max_flows = 1;
        for mode in [FlowLookupMode::HashTree, FlowLookupMode::Hash] {
            let mut t = table(&uni_specs());
            t.set_flow_lookup(mode);
            for port in 1..=16 {
                t.process(&tcp(("10.0.0.1", port), B, 0, 1), 1, &one);
            }
            consistent(&t);
            let collisions = t.stats.expired[ExpiryReason::Collision as usize];
            if mode == FlowLookupMode::Hash {
                assert!(t.flows.len() <= 2);
                // Every flow that left did so for its slot.
                assert_eq!(collisions, t.pending.len() as u64);
                assert!(collisions > 0);
                assert_eq!(
                    t.pending[0].flow_end_reason,
                    FLOW_END_REASON_LACK_OF_RESOURCE
                );
            } else {
                assert_eq!(collisions, 0);
            }
        }
    }

    #[test]
    fn a_flow_above_the_watermark_is_expired_with_the_packet() {
        for (percent, mark) in [(99, 4_252_017_623), (50, 1u64 << 31)] {
            let t = expiry_at(percent, mark - 1);
            assert!(t.flows.is_empty(), "{percent}%");
            let old = &t.pending[0];
            assert_eq!((old.octets[0], old.packets[0]), (mark + 1, 3));
            assert_eq!(old.expiry_reason, ExpiryReason::OverBytes);
            assert_eq!(old.flow_end_reason, FLOW_END_REASON_LACK_OF_RESOURCE);
            assert_eq!(t.stats.expired[ExpiryReason::OverBytes as usize], 1);
        }
    }

    #[test]
    fn a_packet_that_would_pass_the_limit_starts_a_new_flow_below_the_watermark_too() {
        let mut t = watermarked_table(&uni_specs_with_octets(1), 99);
        t.process(&tcp(A, B, 0, 1), 200, &param());
        t.process(&tcp(A, B, 0, 2), 100, &param());
        consistent(&t);
        assert_eq!(t.pending[0].octets[0], 200);
        assert_eq!(only_flow(&t).octets[0], 100);
    }

    #[test]
    fn the_watermark_is_the_percentage_with_the_fraction_cut_off() {
        for length in 1..=8 {
            let limit = counter_limit(length);
            for percent in 1..=100u8 {
                let exact = (u128::from(limit) + 1) * u128::from(percent) / 100;
                let expected = exact.min(u128::from(limit));
                assert_eq!(
                    u128::from(watermark(limit, percent)),
                    expected,
                    "length {length}, {percent}%"
                );
            }
        }
    }

    #[test]
    fn the_watermarks_of_the_smallest_and_the_largest_counter() {
        assert_eq!(watermark(counter_limit(1), 99), 253);
        assert_eq!(watermark(counter_limit(8), 100), u64::MAX);
        assert_eq!(watermark(counter_limit(8), 50), 1 << 63);
        // A packet at the largest value does not overflow the sum.
        let mut t = watermarked_table(&uni_specs(), 99);
        t.process(&tcp(A, B, 0, 1), 1, &param());
        let key = Arc::clone(&only_flow(&t).key);
        t.flows.get_mut(&*key).unwrap().octets[0] = u64::MAX;
        t.process(&tcp(A, B, 0, 2), 1, &param());
        consistent(&t);
        assert_eq!(t.pending[0].octets[0], u64::MAX);
        assert_eq!(only_flow(&t).octets[0], 1);
    }

    #[test]
    fn the_end_of_a_tcp_connection_in_a_uni_table() {
        let mut t = table(&uni_specs());
        t.process(&tcp(A, B, 0x10, 100), 60, &param());
        assert_eq!(only_flow(&t).expiry_reason, ExpiryReason::Tcp);
        assert_eq!(only_flow(&t).expiry_key.unwrap().expires_at, 100 + 3600);
        // Its own FIN is the end.
        t.process(&tcp(A, B, 0x11, 101), 60, &param());
        let flow = only_flow(&t);
        assert_eq!(flow.expiry_reason, ExpiryReason::TcpFin);
        assert_eq!(flow.expiry_key.unwrap().expires_at, 101 + 300);
        assert_eq!(flow.flow_end_reason, FLOW_END_REASON_END_OF_FLOW);
        // RST wins over FIN.
        t.process(&tcp(A, B, 0x04, 102), 60, &param());
        let flow = only_flow(&t);
        assert_eq!(flow.expiry_reason, ExpiryReason::TcpRst);
        assert_eq!(flow.expiry_key.unwrap().expires_at, 102 + 120);
        consistent(&t);
    }

    #[test]
    fn the_end_of_a_tcp_connection_in_a_bi_table_needs_both_fins() {
        let mut t = table(&bi_specs());
        t.process(&tcp(A, B, 0x11, 100), 60, &param());
        assert_eq!(only_flow(&t).expiry_reason, ExpiryReason::Tcp);
        t.process(&tcp(B, A, 0x11, 101), 60, &param());
        let flow = only_flow(&t);
        assert_eq!(flow.expiry_reason, ExpiryReason::TcpFin);
        assert_eq!(flow.expiry_key.unwrap().expires_at, 101 + 300);
        // RST of either side.
        let mut t = table(&bi_specs());
        t.process(&tcp(A, B, 0x10, 100), 60, &param());
        t.process(&tcp(B, A, 0x04, 101), 60, &param());
        assert_eq!(only_flow(&t).expiry_reason, ExpiryReason::TcpRst);
    }

    #[test]
    fn a_timeout_cache_does_not_end_a_flow_at_the_end_of_a_connection() {
        // `-t tcp.rst=0` and `tcp.fin=0`, as a timeoutCache sets them.
        let timeout_cache = FlowTrackParameters {
            tcp_rst_timeout: 0,
            tcp_fin_timeout: 0,
            ..param()
        };
        let mut t = table(&uni_specs());
        t.process(&tcp(A, B, 0x05, 100), 60, &timeout_cache);
        let flow = only_flow(&t);
        assert_eq!(flow.expiry_reason, ExpiryReason::Tcp);
        assert_eq!(flow.expiry_key.unwrap().expires_at, 100 + 3600);
    }

    #[test]
    fn the_timeouts_of_a_protocol_are_used_with_a_protocol_key() {
        let mut t = table(&uni_specs());
        t.process(&packet(17, A, B, 0, 100), 60, &param());
        let flow = only_flow(&t);
        assert_eq!(flow.expiry_reason, ExpiryReason::Udp);
        assert_eq!(flow.expiry_key.unwrap().expires_at, 100 + 300);
        let icmp = ParsedPacket {
            has_ports: false,
            has_icmp: true,
            dst_port: 0x0800,
            ..packet(1, A, B, 0, 100)
        };
        let mut specs = uni_specs();
        specs.retain(|s| !s.name.ends_with("port"));
        let mut t = table(&specs);
        t.process(&icmp, 60, &param());
        assert_eq!(only_flow(&t).expiry_reason, ExpiryReason::Icmp);
    }

    #[test]
    fn without_a_protocol_key_only_the_general_timeout_and_the_lifetime_are_used() {
        let mut specs = uni_specs();
        specs.retain(|s| s.name != "proto");
        let mut t = table(&specs);
        let p = FlowTrackParameters {
            general_timeout: 77,
            ..param()
        };
        t.process(&tcp(A, B, 0x04, 100), 60, &p);
        t.process(&packet(17, A, B, 0, 100), 60, &p);
        for flow in t.flows.values() {
            assert_eq!(flow.expiry_reason, ExpiryReason::General);
            assert_eq!(flow.expiry_key.unwrap().expires_at, 100 + 77);
            assert_eq!(flow.flow_end_reason, FLOW_END_REASON_IDLE_TIMEOUT);
        }
        // The maximum lifetime still applies.
        let p = FlowTrackParameters {
            maximum_lifetime: 10,
            ..p
        };
        t.process(&tcp(A, B, 0, 105), 60, &p);
        let flow = t
            .flows
            .values()
            .find(|f| f.flow_last.tv_sec == 105)
            .unwrap();
        assert_eq!(flow.expiry_key.unwrap().expires_at, 100 + 10);
    }

    #[test]
    fn the_maximum_lifetime_ends_a_flow_at_once_after_it_is_exceeded() {
        let p = FlowTrackParameters {
            maximum_lifetime: 60,
            ..param()
        };
        let mut t = table(&uni_specs());
        t.process(&tcp(A, B, 0x10, 100), 60, &p);
        // The idle time of 3600 is cut at the end of the lifetime.
        assert_eq!(only_flow(&t).expiry_key.unwrap().expires_at, 100 + 60);
        t.process(&tcp(A, B, 0x10, 160), 60, &p);
        assert_eq!(only_flow(&t).expiry_key.unwrap().expires_at, 160);
        t.process(&tcp(A, B, 0x10, 161), 60, &p);
        let flow = only_flow(&t);
        assert_eq!(flow.expiry_key.unwrap().expires_at, 0);
        assert_eq!(flow.expiry_reason, ExpiryReason::MaxLife);
        assert_eq!(flow.flow_end_reason, FLOW_END_REASON_ACTIVE_TIMEOUT);
        consistent(&t);
    }

    const C: (&str, u16) = ("10.0.0.3", 5555);

    /// Three UDP flows from A, B and C to the same peer, started at 100, 110 and 120.
    fn three_udp_flows(p: &FlowTrackParameters) -> LayoutFlowTable {
        let mut t = table(&uni_specs());
        for (src, secs) in [(A, 100), (B, 110), (C, 120)] {
            t.process(&packet(17, src, ("10.0.0.9", 53), 0, secs), 60, p);
        }
        consistent(&t);
        t
    }

    #[test]
    fn a_scan_takes_the_expired_flows_in_the_order_of_their_events() {
        let p = param();
        let mut t = three_udp_flows(&p);
        // The UDP timeout is 300 s: the first flow is due after 400, the second after 410.
        assert!(t.scan(ExpireMode::Normal, 400, &p).is_empty());
        let out = t.scan(ExpireMode::Normal, 411, &p);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].flow_start.tv_sec, 100);
        assert_eq!(out[1].flow_start.tv_sec, 110);
        assert!(out.iter().all(|f| f.expiry_key.is_none()));
        assert_eq!(t.stats.flows_expired, 2);
        assert_eq!(t.stats.expired[ExpiryReason::Udp as usize], 2);
        consistent(&t);
        assert_eq!(t.flows.len(), 1);
    }

    #[test]
    fn a_flush_takes_every_flow_and_counts_them_as_flushed() {
        let p = param();
        let mut t = three_udp_flows(&p);
        let out = t.scan(ExpireMode::All, 0, &p);
        assert_eq!(out.len(), 3);
        assert!(out.iter().all(|f| f.expiry_reason == ExpiryReason::Flush));
        assert_eq!(t.stats.expired[ExpiryReason::Flush as usize], 3);
        assert!(t.flows.is_empty() && t.expiries.is_empty());
    }

    #[test]
    fn a_flow_of_the_maximum_lifetime_is_counted_as_such() {
        let p = FlowTrackParameters {
            maximum_lifetime: 60,
            ..param()
        };
        let mut t = table(&uni_specs());
        t.process(&tcp(A, B, 0x10, 100), 60, &p);
        t.process(&tcp(A, B, 0x10, 160), 60, &p);
        let out = t.scan(ExpireMode::Normal, 1000, &p);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].expiry_reason, ExpiryReason::MaxLife);
        // The flowEndReason is the one that the packet left.
        assert_eq!(out[0].flow_end_reason, FLOW_END_REASON_IDLE_TIMEOUT);
        assert_eq!(t.stats.expired[ExpiryReason::MaxLife as usize], 1);
    }

    #[test]
    fn the_forced_flows_are_scanned_in_every_mode_but_the_others_only_in_normal() {
        let p = param();
        let mut t = three_udp_flows(&p);
        assert_eq!(t.force_expire(1, &p), 1);
        assert_eq!(t.stats.flows_force_expired, 1);
        consistent(&t);
        let out = t.scan(ExpireMode::Forced, 10_000, &p);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].flow_start.tv_sec, 100);
        assert_eq!(out[0].expiry_reason, ExpiryReason::Overflows);
        assert_eq!(out[0].flow_end_reason, FLOW_END_REASON_IDLE_TIMEOUT);
        assert_eq!(t.flows.len(), 2);
    }

    #[test]
    fn a_forced_flow_reports_the_lack_of_resources_only_when_asked() {
        let p = FlowTrackParameters {
            report_lack_of_resources: true,
            ..param()
        };
        let mut t = three_udp_flows(&p);
        t.force_expire(1, &p);
        let out = t.scan(ExpireMode::Forced, 10_000, &p);
        assert_eq!(out[0].flow_end_reason, FLOW_END_REASON_LACK_OF_RESOURCE);
    }

    #[test]
    fn forcing_more_flows_than_there_are_moves_all_of_them() {
        let p = param();
        let mut t = three_udp_flows(&p);
        assert_eq!(t.force_expire(10, &p), 3);
        assert_eq!(t.next_expire(0, &p), Some(0));
        consistent(&t);
    }

    #[test]
    fn a_packet_of_a_forced_flow_works_out_its_event_again() {
        let p = param();
        let mut t = three_udp_flows(&p);
        t.force_expire(1, &p);
        t.process(&packet(17, A, ("10.0.0.9", 53), 0, 130), 60, &p);
        consistent(&t);
        let flow = t
            .flows
            .values()
            .find(|f| f.flow_start.tv_sec == 100)
            .unwrap();
        assert_eq!(flow.expiry_key.unwrap().expires_at, 130 + 300);
        assert_eq!(flow.expiry_reason, ExpiryReason::Udp);
        assert_eq!(flow.flow_end_reason, FLOW_END_REASON_IDLE_TIMEOUT);
        assert!(t.scan(ExpireMode::Forced, 10_000, &p).is_empty());
    }

    #[test]
    fn the_flows_over_the_limit_are_forced_out_oldest_first() {
        let p = FlowTrackParameters {
            max_flows: 1,
            ..param()
        };
        let mut t = three_udp_flows(&p);
        let out = all_over_limit(&mut t, 200, &p);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].flow_start.tv_sec, 100);
        assert_eq!(out[1].flow_start.tv_sec, 110);
        assert!(
            out.iter()
                .all(|f| f.expiry_reason == ExpiryReason::Overflows)
        );
        assert_eq!(t.flows.len(), 1);
        assert_eq!(t.stats.flows_force_expired, 2);
        assert_eq!(t.stats.expired[ExpiryReason::Overflows as usize], 2);
        consistent(&t);
    }

    #[test]
    fn a_table_within_its_limit_is_not_forced() {
        let p = param();
        let mut t = three_udp_flows(&p);
        assert!(all_over_limit(&mut t, 200, &p).is_empty());
        assert_eq!(t.stats.flows_force_expired, 0);
    }

    #[test]
    fn the_flows_that_overflowed_a_counter_leave_with_the_next_scan_first() {
        let p = param();
        let mut t = exact_table(&sized_packets_specs());
        t.process(&packet(17, A, B, 0, 100), 60, &p);
        t.process(&packet(17, C, B, 0, 101), 60, &p);
        // A second packet of the first flow does not fit its one-octet counter.
        let mut spec_ok = true;
        for _ in 0..255 {
            spec_ok &= t.process(&packet(17, A, B, 0, 102), 60, &p) == Outcome::Counted;
        }
        assert!(spec_ok);
        assert_eq!(t.pending.len(), 1);
        let out = t.scan(ExpireMode::Forced, 0, &p);
        assert_eq!(out[0].expiry_reason, ExpiryReason::OverBytes);
        assert_eq!(out[0].packets[0], 255);
        assert!(t.pending.is_empty());
        // It was counted when it was made, and is not counted again by the scan.
        assert_eq!(t.stats.expired[ExpiryReason::OverBytes as usize], 1);
        assert_eq!(t.stats.flows_expired, 1);
        consistent(&t);
    }

    fn sized_packets_specs() -> Vec<FieldSpec> {
        let mut specs = uni_specs();
        for spec in &mut specs {
            if spec.name == "packets" {
                spec.length = Some(1);
            }
        }
        specs
    }

    #[test]
    fn the_next_expiry_is_rounded_up_to_the_interval() {
        let p = FlowTrackParameters {
            expiry_interval: 60,
            ..param()
        };
        let mut t = table(&uni_specs());
        assert_eq!(t.next_expire(0, &p), None);
        t.process(&packet(17, A, B, 0, 100), 60, &p);
        // Due at 400, which is rounded up to 420; 999 ms are added as `expire.rs` does.
        assert_eq!(t.next_expire(300, &p), Some(999 + 120 * 1000));
        assert_eq!(t.next_expire(500, &p), Some(0));
    }

    #[test]
    fn the_time_of_the_expiry_is_the_last_packet_with_adjust_time() {
        let mut p = param();
        p.last_packet_time = TimeVal {
            tv_sec: 12345,
            tv_usec: 0,
        };
        p.adjust_time = true;
        assert_eq!(current_sec(&p), 12345);
        p.adjust_time = false;
        assert!(current_sec(&p) > 1_700_000_000);
    }

    /// The addresses of IPv6 as the keys.
    fn v6_specs() -> Vec<FieldSpec> {
        vec![
            field("proto", "protocolIdentifier", true),
            field("sip", "sourceIPv6Address", true),
            field("dip", "destinationIPv6Address", true),
            field("octets", "octetDeltaCount", false),
            field("packets", "packetDeltaCount", false),
        ]
    }

    fn mapping_table(mode: TableMode, ipv4_map_ipv6: bool) -> LayoutFlowTable {
        let settings = crate::cache::layout::compile::Settings {
            mode,
            ipv4_map_ipv6,
            ..Default::default()
        };
        LayoutFlowTable::new(&compile(&v6_specs(), settings).expect("the Layout is valid"))
    }

    fn ipv6(mut packet: ParsedPacket, src: &str, dst: &str) -> ParsedPacket {
        packet.af = AF_INET6;
        packet.src_ip = src.parse().unwrap();
        packet.dst_ip = dst.parse().unwrap();
        packet
    }

    #[test]
    fn ipv4_packets_are_measured_by_a_layout_of_the_ipv6_address_elements_with_the_mapping() {
        let p = param();
        let v4 = packet(17, ("10.0.0.1", 1), ("10.0.0.2", 2), 0, 100);
        let mut strict = mapping_table(TableMode::Uni, false);
        assert_eq!(strict.process(&v4, 60, &p), Outcome::NotMatching);
        let mut mapped = mapping_table(TableMode::Uni, true);
        assert_eq!(mapped.process(&v4, 60, &p), Outcome::Counted);
        assert_eq!(mapped.process(&v4, 40, &p), Outcome::Counted);
        let flow = only_flow(&mapped);
        assert_eq!((flow.octets[0], flow.packets[0]), (100, 2));
    }

    #[test]
    fn the_address_family_is_a_part_of_the_key_so_a_mapped_address_of_ipv6_is_another_flow() {
        let p = param();
        let mut t = mapping_table(TableMode::Uni, true);
        let v4 = packet(17, ("10.0.0.1", 1), ("10.0.0.2", 2), 0, 100);
        let v6 = ipv6(v4.clone(), "::ffff:10.0.0.1", "::ffff:10.0.0.2");
        t.process(&v4, 60, &p);
        t.process(&v6, 60, &p);
        assert_eq!(t.flows.len(), 2);
        // The key is the protocol, the two addresses, and the family that the Layout did not name.
        let mut families: Vec<u8> = t.flows.keys().map(|k| k[k.len() - 1]).collect();
        families.sort();
        assert_eq!(families, [4, 6]);
        assert!(t.flows.keys().all(|k| k.len() == 1 + 16 + 16 + 1));
    }

    #[test]
    fn a_layout_that_names_ipversion_does_not_get_it_twice() {
        let mut specs = v6_specs();
        specs.push(field("ver", "ipVersion", true));
        let settings = crate::cache::layout::compile::Settings {
            mode: TableMode::Uni,
            ipv4_map_ipv6: true,
            ..Default::default()
        };
        let mut t = LayoutFlowTable::new(&compile(&specs, settings).unwrap());
        let v4 = packet(17, ("10.0.0.1", 1), ("10.0.0.2", 2), 0, 100);
        t.process(&v4, 60, &param());
        assert_eq!(only_flow(&t).key.len(), 1 + 16 + 16 + 1);
    }

    #[test]
    fn both_directions_of_an_ipv4_conversation_are_one_flow_with_the_mapping() {
        let p = param();
        let mut t = mapping_table(TableMode::Bi, true);
        t.process(
            &packet(17, ("10.0.0.1", 1), ("10.0.0.2", 2), 0, 100),
            60,
            &p,
        );
        t.process(
            &packet(17, ("10.0.0.2", 2), ("10.0.0.1", 1), 0, 101),
            40,
            &p,
        );
        let flow = only_flow(&t);
        assert_eq!((flow.packets[0], flow.packets[1]), (1, 1));
    }

    #[test]
    fn icmp_packets_are_measured_with_destination_port_key_only_with_the_option() {
        let p = param();
        let icmp4 = ParsedPacket {
            has_ports: false,
            has_icmp: true,
            dst_port: 0x0800,
            ..packet(1, A, B, 0, 100)
        };
        let icmp6 = ipv6(
            ParsedPacket {
                has_ports: false,
                has_icmp: true,
                dst_port: 0x8700,
                ..packet(58, A, B, 0, 101)
            },
            "2001:db8::1",
            "2001:db8::2",
        );

        let table_with = |specs: &[FieldSpec], on: bool| {
            let settings = crate::cache::layout::compile::Settings {
                mode: TableMode::Uni,
                ipv4_map_ipv6: false,
                icmp_type_code_as_destination_transport_port: on,
                ..Default::default()
            };
            LayoutFlowTable::new(&compile(specs, settings).expect("the Layout is valid"))
        };

        let specs4 = uni_specs();
        let mut on4 = table_with(&specs4, true);
        assert_eq!(on4.process(&icmp4, 60, &p), Outcome::Counted);
        let flow4 = only_flow(&on4);
        assert_eq!(&flow4.key[flow4.key.len() - 4..], &[0, 0, 0x08, 0x00]);
        let mut off4 = table_with(&specs4, false);
        assert_eq!(off4.process(&icmp4, 60, &p), Outcome::NotMatching);
        assert_eq!(off4.stats.not_matching, 1);

        let mut specs6 = v6_specs();
        specs6.push(field("sport", "sourceTransportPort", true));
        specs6.push(field("dport", "destinationTransportPort", true));
        let mut on6 = table_with(&specs6, true);
        assert_eq!(on6.process(&icmp6, 60, &p), Outcome::Counted);
        let flow6 = only_flow(&on6);
        assert_eq!(&flow6.key[flow6.key.len() - 4..], &[0, 0, 0x87, 0x00]);
        let mut off6 = table_with(&specs6, false);
        assert_eq!(off6.process(&icmp6, 60, &p), Outcome::NotMatching);
        assert_eq!(off6.stats.not_matching, 1);
    }
}

#[cfg(test)]
mod interface_tests {
    use super::*;
    use crate::cache::layout::compile::{FieldSpec, compile};

    /// The interfaces of the flows after a packet on each of the interfaces 3 and 4.
    fn interfaces_of_the_flows(interface_is_key: bool) -> Vec<Option<u32>> {
        let field = |name: &str, ie: &str, key: bool| FieldSpec {
            name: name.to_string(),
            ie_name: Some(ie.to_string()),
            is_flow_key: key,
            ..Default::default()
        };
        let layout = compile(
            &[
                field("s", "sourceIPv4Address", true),
                field("i", "ingressInterface", interface_is_key),
            ],
            TableMode::Uni,
        )
        .unwrap();
        let mut table = LayoutFlowTable::new(&layout);
        let mut param = FlowTrackParameters {
            max_flows: 100,
            ..Default::default()
        };
        let packet = ParsedPacket {
            af: libc::AF_INET as u16,
            src_ip: "10.0.0.1".parse().unwrap(),
            dst_ip: "10.0.0.2".parse().unwrap(),
            ..Default::default()
        };
        for interface in [3, 4] {
            param.input_interface = Some(interface);
            assert_eq!(table.process(&packet, 100, &param), Outcome::Counted);
        }
        let mut interfaces: Vec<_> = table.flows.values().map(|f| f.interface).collect();
        interfaces.sort();
        interfaces
    }

    #[test]
    fn each_interface_has_its_own_flows_when_it_is_a_key_field() {
        assert_eq!(interfaces_of_the_flows(true), [Some(3), Some(4)]);
    }

    #[test]
    fn a_non_key_interface_is_that_of_the_first_packet() {
        assert_eq!(interfaces_of_the_flows(false), [Some(3)]);
    }
}

#[cfg(test)]
mod permanent_tests {
    use super::*;
    use crate::cache::layout::compile::{FieldSpec, Settings, compile};

    fn table() -> LayoutFlowTable {
        let field = |name: &str, ie: &str, key: bool| FieldSpec {
            name: name.to_string(),
            ie_name: Some(ie.to_string()),
            is_flow_key: key,
            ..Default::default()
        };
        let layout = compile(
            &[
                field("s", "sourceIPv4Address", true),
                field("o", "octetDeltaCount", false),
            ],
            Settings {
                export_interval: Some(10),
                ..Default::default()
            },
        )
        .unwrap();
        LayoutFlowTable::new(&layout)
    }

    fn packet(source: &str) -> ParsedPacket {
        ParsedPacket {
            af: libc::AF_INET as u16,
            src_ip: source.parse().unwrap(),
            dst_ip: "10.0.0.9".parse().unwrap(),
            ..Default::default()
        }
    }

    #[test]
    fn the_flows_are_reported_every_interval_with_delta_counters_and_stay() {
        let mut table = table();
        // The time of the expiry is that of the last packet.
        let mut param = FlowTrackParameters {
            max_flows: 1,
            adjust_time: true,
            ..Default::default()
        };
        param.last_packet_time.tv_sec = 1000;
        table.process(&packet("10.0.0.1"), 100, &param);
        table.process(&packet("10.0.0.1"), 50, &param);
        // The table is full: a new flow is not taken.
        assert_eq!(table.process(&packet("10.0.0.2"), 1, &param), Outcome::Full);
        assert_eq!(table.stats.not_created, 1);
        assert!(table.scan(ExpireMode::Normal, 1009, &param).is_empty());
        let octets = |flows: Vec<LayoutFlow>| flows.iter().map(|f| f.octets[0]).collect::<Vec<_>>();
        assert_eq!(octets(table.scan(ExpireMode::Normal, 1010, &param)), [150]);
        assert_eq!(table.flows.len(), 1);
        // Nothing to report without packets; then the packets since the last record.
        assert!(table.scan(ExpireMode::Normal, 1020, &param).is_empty());
        table.process(&packet("10.0.0.1"), 7, &param);
        assert_eq!(octets(table.scan(ExpireMode::All, 1021, &param)), [7]);
        assert!(table.flows.is_empty());
    }
}
