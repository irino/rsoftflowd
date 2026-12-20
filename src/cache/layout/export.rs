// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The Template and the Data Records of a Cache with a Layout
//! (`doc/GOFLOWD-CACHE-LAYOUT-DESIGN.en.md`, 4.8).
//!
//! [`LayoutEncoder`] makes the Template Record of a Layout and the Data Records of its flows.
//! [`LayoutEncoder::build_packets`] puts them into IPFIX Messages (or NetFlow v9 Export
//! Packets) and does not send anything, so that the bytes can be tested; [`send_layout_flows`]
//! sends them.

use crate::cache::layout::compile::{AGGREGATES, Field, Layout, REVERSE_ENTERPRISE_NUMBER};
use crate::cache::layout::extract::Value;
use crate::cache::layout::pairs::counterpart;
use crate::cache::layout::table::{LayoutFlow, firsts, largest};
use crate::common::FlowTrackParameters;
use crate::exporter::NetflowTarget;
use crate::exporter::export_common::{
    IPFIX_TEMPLATE_SET_ID, NETFLOW9_TEMPLATE_SET_ID, export_build_flow_header,
    ipfix_get_max_l4_payload_size, template_refresh_packets, template_refresh_seconds,
    template_resend_generation,
};

/// The first Template ID that a Layout can have (RFC 7011: 256 and up are Data Sets).
pub const FIRST_TEMPLATE_ID: u16 = 256;

/// The bit of the Information Element identifier that says that an enterprise number follows.
const ENTERPRISE_BIT: u16 = 0x8000;

/// The largest Information Element number of NetFlow v9 (RFC 3954 has no enterprise numbers
/// and the registry keeps 1 to 127 for it).
const NETFLOW9_LAST_ELEMENT: u16 = 127;

/// How the flows of a table become records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordMode {
    /// A record for each direction that has packets, with the forward Information Elements
    /// only.
    Split,
    /// One record with the forward and the Reverse Information Elements (RFC 5103).
    Single,
}

/// Which side of a `Bi` flow is the forward direction of its record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Orientation {
    /// The side of the first packet (RFC 5103, Initiator).
    Initiator,
    /// The side with the lower address, as the flows of the command line do.
    LowerSide,
}

/// Where the value of a field comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    /// A key field: its place in the key, and the place of the other end of its pair.
    Key {
        offset: usize,
        counterpart: Option<usize>,
    },
    Octets,
    Packets,
    TcpFlags,
    /// The value of the first packet; the place in `LayoutFlow::first`.
    First(usize),
    StartSysUpTime,
    EndSysUpTime,
    StartSeconds,
    EndSeconds,
    StartMilliseconds,
    EndMilliseconds,
    EndReason,
}

#[derive(Clone, Debug)]
struct EncodedField {
    id: u16,
    reverse: bool,
    length: u16,
    source: Source,
}

/// The Template and the encoder of the records of one Layout.
#[derive(Clone, Debug)]
pub struct LayoutEncoder {
    pub template_id: u16,
    /// 9 (NetFlow v9) or 10 (IPFIX).
    pub version: u16,
    pub record_mode: RecordMode,
    pub orientation: Orientation,
    fields: Vec<EncodedField>,
    record_len: usize,
}

impl LayoutEncoder {
    /// Makes the encoder.  NetFlow v9 has no enterprise numbers, so a Layout with a Reverse
    /// Information Element, or with an element above 127, cannot be exported with it.
    pub fn new(layout: &Layout, template_id: u16, version: u16) -> Result<Self, String> {
        if version != 9 && version != 10 {
            return Err(format!("version {version} has no templates"));
        }
        if template_id < FIRST_TEMPLATE_ID {
            return Err(format!("template ID {template_id} is below 256"));
        }
        if version == 9
            && let Some(field) = layout
                .fields
                .iter()
                .find(|f| f.reverse || f.ie.id > NETFLOW9_LAST_ELEMENT)
        {
            return Err(format!(
                "cacheField \"{}\": {} cannot be exported with NetFlow v9",
                field.name, field.ie.name
            ));
        }
        let firsts = firsts(layout);
        let mut offset = 0;
        let mut key_places: Vec<(u16, usize)> = Vec::new();
        for field in layout.fields.iter().filter(|f| f.key) {
            key_places.push((field.ie.id, offset));
            offset += usize::from(field.ie.ty.standard_length().unwrap_or(0));
        }
        let place_of = |id: u16| key_places.iter().find(|&&(k, _)| k == id).map(|&(_, o)| o);
        let fields: Vec<EncodedField> = layout
            .fields
            .iter()
            .map(|field| EncodedField {
                id: field.ie.id,
                reverse: field.reverse,
                length: field.length,
                source: source_of(field, &firsts, &place_of),
            })
            .collect();
        let record_len = fields.iter().map(|f| usize::from(f.length)).sum();
        Ok(LayoutEncoder {
            template_id,
            version,
            // One record with the Reverse fields when there are some; otherwise one for each
            // direction.  A unidirectional Layout with a Reverse field has its one record, and the
            // Reverse fields are 0.
            record_mode: if layout.fields.iter().any(|f| f.reverse) {
                RecordMode::Single
            } else {
                RecordMode::Split
            },
            orientation: Orientation::Initiator,
            fields,
            record_len,
        })
    }

    /// Appends the Template Set that holds the Template Record (RFC 7011 section 3.4.1, RFC
    /// 3954 section 5.2).
    pub fn put_template(&self, packet: &mut Vec<u8>) {
        let set_start = packet.len();
        let set_id = if self.version == 10 {
            IPFIX_TEMPLATE_SET_ID
        } else {
            NETFLOW9_TEMPLATE_SET_ID
        };
        packet.extend_from_slice(&set_id.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&self.template_id.to_be_bytes());
        packet.extend_from_slice(&(self.fields.len() as u16).to_be_bytes());
        for field in &self.fields {
            if field.reverse {
                packet.extend_from_slice(&(field.id | ENTERPRISE_BIT).to_be_bytes());
                packet.extend_from_slice(&field.length.to_be_bytes());
                packet.extend_from_slice(&REVERSE_ENTERPRISE_NUMBER.to_be_bytes());
            } else {
                packet.extend_from_slice(&field.id.to_be_bytes());
                packet.extend_from_slice(&field.length.to_be_bytes());
            }
        }
        pad_and_close_set(packet, set_start);
    }

    /// The sides that are the forward direction of the records of `flow`.
    fn forward_sides(&self, flow: &LayoutFlow) -> Vec<usize> {
        match self.record_mode {
            RecordMode::Single => vec![match self.orientation {
                Orientation::Initiator => usize::from(flow.initiator),
                Orientation::LowerSide => 0,
            }],
            RecordMode::Split => (0..2).filter(|&side| flow.packets[side] > 0).collect(),
        }
    }

    /// Appends the Data Record of `flow` that has `forward` as its forward direction.
    pub fn encode_record(
        &self,
        flow: &LayoutFlow,
        forward: usize,
        param: &FlowTrackParameters,
        out: &mut Vec<u8>,
    ) {
        for field in &self.fields {
            let side = if field.reverse { 1 - forward } else { forward };
            let length = field.length;
            match field.source {
                Source::Key {
                    offset,
                    counterpart,
                } => {
                    // The key holds side 0 first, so the other side is the other end of the
                    // pair.
                    let offset = match counterpart {
                        Some(other) if forward == 1 => other,
                        _ => offset,
                    };
                    out.extend_from_slice(&flow.key[offset..offset + usize::from(length)]);
                }
                Source::Octets => write_uint(flow.octets[side], length, out),
                Source::Packets => write_uint(flow.packets[side], length, out),
                Source::TcpFlags => write_uint(u128::from(flow.tcp_flags[side]), length, out),
                Source::First(place) => write_first(flow.first[side][place], length, out),
                Source::StartSysUpTime => write_uint(
                    u128::from(flow.flow_start.sub_ms(&param.system_boot_time)),
                    length,
                    out,
                ),
                Source::EndSysUpTime => write_uint(
                    u128::from(flow.flow_last.sub_ms(&param.system_boot_time)),
                    length,
                    out,
                ),
                Source::StartSeconds => write_uint(flow.flow_start.tv_sec as u128, length, out),
                Source::EndSeconds => write_uint(flow.flow_last.tv_sec as u128, length, out),
                Source::StartMilliseconds => write_uint(milliseconds(flow.flow_start), length, out),
                Source::EndMilliseconds => write_uint(milliseconds(flow.flow_last), length, out),
                Source::EndReason => out.push(flow.flow_end_reason),
            }
        }
    }

    /// Appends the Data Records of `flow`; returns how many.
    pub fn encode_flow(
        &self,
        flow: &LayoutFlow,
        param: &FlowTrackParameters,
        out: &mut Vec<u8>,
    ) -> usize {
        let sides = self.forward_sides(flow);
        for &side in &sides {
            self.encode_record(flow, side, param, out);
        }
        sides.len()
    }

    /// Puts `flows` into messages of at most `max_payload` octets.  The Template goes in the
    /// first message and then when `clock` says so.  With `templates_to_every_destination` (the
    /// flows are shared among destinations), a message of the Template alone is made for it, as
    /// `send_ipfix_flows()` does.
    ///
    /// `param.records_sent` and `param.flows_dropped` are updated; `flows_exported` and
    /// `packets_sent` are left to the caller, which knows what was sent.  Returns the messages
    /// and the number of flows that are in them (a flow that does not fit in a message is
    /// dropped, and is not one of them).
    pub fn build_packets(
        &self,
        flows: &[&LayoutFlow],
        param: &mut FlowTrackParameters,
        clock: &mut dyn TemplateClock,
        max_payload: usize,
        templates_to_every_destination: bool,
        v9_sequence: &mut u32,
    ) -> (Vec<Message>, usize) {
        let mut messages = Vec::new();
        let mut exported = 0;
        let mut j = 0;
        let mut record = Vec::with_capacity(self.record_len.max(1) * 2);
        while j < flows.len() {
            let mut packet = Vec::with_capacity(max_payload);
            export_build_flow_header(&mut packet, self.version, param);
            let mut template_records = 0;
            if clock.due() {
                self.put_template(&mut packet);
                clock.sent();
                template_records = 1;
                if templates_to_every_destination {
                    self.close_message(&mut packet, 0, template_records, param, v9_sequence);
                    messages.push(Message {
                        bytes: std::mem::take(&mut packet),
                        to_every_destination: true,
                    });
                    export_build_flow_header(&mut packet, self.version, param);
                    template_records = 0;
                }
            }
            let set_start = packet.len();
            packet.extend_from_slice(&self.template_id.to_be_bytes());
            packet.extend_from_slice(&0u16.to_be_bytes());
            let mut records = 0;
            let mut taken = 0;
            while j + taken < flows.len() {
                record.clear();
                let count = self.encode_flow(flows[j + taken], param, &mut record);
                // The set is padded to a multiple of 4 octets at the end.
                if packet.len() + record.len() + 3 > max_payload {
                    break;
                }
                packet.extend_from_slice(&record);
                records += count;
                taken += 1;
            }
            if taken == 0 {
                // The first flow does not fit in an empty message: it is not exported.  A
                // message that has the Template is still sent.
                packet.truncate(set_start);
                param.flows_dropped += 1;
                j += 1;
                if template_records > 0 {
                    self.close_message(&mut packet, 0, template_records, param, v9_sequence);
                    messages.push(Message {
                        bytes: packet,
                        to_every_destination: false,
                    });
                    clock.packet_done();
                }
                continue;
            }
            pad_and_close_set(&mut packet, set_start);
            self.close_message(&mut packet, records, template_records, param, v9_sequence);
            param.records_sent += records as u64;
            messages.push(Message {
                bytes: packet,
                to_every_destination: false,
            });
            clock.packet_done();
            j += taken;
            exported += taken;
        }
        (messages, exported)
    }

    /// Writes the length and the sequence number (or the count) in the header.
    ///
    /// The sequence number of an IPFIX Message is the number of Data Records sent before it
    /// (RFC 7011 section 3.1).
    fn close_message(
        &self,
        packet: &mut [u8],
        data_records: usize,
        template_records: usize,
        param: &FlowTrackParameters,
        v9_sequence: &mut u32,
    ) {
        if self.version == 10 {
            let length = packet.len() as u16;
            packet[2..4].copy_from_slice(&length.to_be_bytes());
            let sequence = (param.records_sent & 0xffff_ffff) as u32;
            packet[8..12].copy_from_slice(&sequence.to_be_bytes());
        } else {
            // RFC 3954 section 5.1: the count is of the Template and the Data records.
            let count = (data_records + template_records) as u16;
            packet[2..4].copy_from_slice(&count.to_be_bytes());
            packet[12..16].copy_from_slice(&v9_sequence.to_be_bytes());
            *v9_sequence = v9_sequence.wrapping_add(1);
        }
    }
}

/// A message that [`LayoutEncoder::build_packets`] made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub bytes: Vec<u8>,
    /// Sent to every destination, not to one of them.
    pub to_every_destination: bool,
}

/// When the Template is sent again (the rule is that of `send_ipfix_flows()`).
pub trait TemplateClock {
    /// Whether the next message has the Template.
    fn due(&mut self) -> bool;
    /// The Template was put in a message.
    fn sent(&mut self);
    /// A message was made.
    fn packet_done(&mut self);
}

/// The state of the Template of one Layout: `templateRefreshPacket` and
/// `templateRefreshTimeout`, and a request of `ipfix_resend_template()`.
///
/// Each Layout has its own, as each has its own Template: the state of `send_ipfix_flows()`
/// is that of the one Template set of the command line, so it cannot be shared.  The first
/// message always has the Template.
pub struct LayoutClock {
    /// Messages until the Template is due; at 0 or below it is due.
    left: i32,
    sent_at: Option<std::time::Instant>,
    resend_seen: u64,
}

impl LayoutClock {
    pub fn new() -> Self {
        LayoutClock {
            left: 0,
            sent_at: None,
            resend_seen: template_resend_generation(),
        }
    }
}

impl Default for LayoutClock {
    fn default() -> Self {
        Self::new()
    }
}

impl TemplateClock for LayoutClock {
    fn due(&mut self) -> bool {
        let seconds = template_refresh_seconds();
        let timed_out = seconds > 0
            && self
                .sent_at
                .is_some_and(|at| at.elapsed().as_secs() >= u64::from(seconds));
        self.left <= 0 || timed_out || self.resend_seen != template_resend_generation()
    }
    fn sent(&mut self) {
        self.left = template_refresh_packets();
        self.sent_at = Some(std::time::Instant::now());
        self.resend_seen = template_resend_generation();
    }
    fn packet_done(&mut self) {
        self.left = self.left.saturating_sub(1);
    }
}

/// Exports `flows` to the destinations; `clock` is the state of the Template of this Layout.
/// Returns the number of messages sent, or -1 when a
/// message could not be sent.
pub fn send_layout_flows(
    encoder: &LayoutEncoder,
    flows: &[&LayoutFlow],
    target: &NetflowTarget,
    param: &mut FlowTrackParameters,
    clock: &mut LayoutClock,
) -> i32 {
    static V9_SEQUENCE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
    let mut sequence = V9_SEQUENCE.load(std::sync::atomic::Ordering::Relaxed);
    let to_every = target.is_loadbalance && target.destinations.len() > 1;
    let (messages, exported) = encoder.build_packets(
        flows,
        param,
        clock,
        ipfix_get_max_l4_payload_size(),
        to_every,
        &mut sequence,
    );
    V9_SEQUENCE.store(sequence, std::sync::atomic::Ordering::Relaxed);
    let mut sent: u32 = 0;
    for message in &messages {
        let result = if message.to_every_destination {
            target.send_to_every_destination(&message.bytes)
        } else {
            target.send_multi_destinations(&message.bytes)
        };
        if result.is_err() {
            return -1;
        }
        sent += 1;
    }
    param.flows_exported += exported as u64;
    param.packets_sent += u64::from(sent);
    sent as i32
}

fn source_of(field: &Field, firsts: &[u16], place_of: &dyn Fn(u16) -> Option<usize>) -> Source {
    let id = field.ie.id;
    if field.key {
        let offset = place_of(id).unwrap_or(0);
        return Source::Key {
            offset,
            counterpart: counterpart(id).and_then(place_of),
        };
    }
    match id {
        1 => Source::Octets,
        2 => Source::Packets,
        6 => Source::TcpFlags,
        21 => Source::EndSysUpTime,
        22 => Source::StartSysUpTime,
        136 => Source::EndReason,
        150 => Source::StartSeconds,
        151 => Source::EndSeconds,
        152 => Source::StartMilliseconds,
        153 => Source::EndMilliseconds,
        _ => {
            debug_assert!(!AGGREGATES.contains(&id));
            Source::First(firsts.iter().position(|&f| f == id).unwrap_or(0))
        }
    }
}

/// Milliseconds since the epoch.
fn milliseconds(time: crate::common::TimeVal) -> u128 {
    time.tv_sec as u128 * 1000 + (time.tv_usec / 1000) as u128
}

/// Appends `value` as an unsigned integer of `length` octets.  A value that does not fit is the
/// largest one (the counters never come to that: the flow is expired before).
fn write_uint(value: u128, length: u16, out: &mut Vec<u8>) {
    let value = value.min(largest(length));
    let bytes = value.to_be_bytes();
    out.extend_from_slice(&bytes[16 - usize::from(length.min(16))..]);
}

/// Appends the value of the first packet, in `length` octets: zeros when the packet had none,
/// and for an integer shorter than its type, the value or the largest one that fits.
fn write_first(value: Option<Value>, length: u16, out: &mut Vec<u8>) {
    let Some(value) = value else {
        out.resize(out.len() + usize::from(length), 0);
        return;
    };
    let standard = value.ie_type().standard_length().unwrap_or(0);
    if length == standard {
        value.write(out);
        return;
    }
    match value {
        Value::U8(v) => write_uint(u128::from(v), length, out),
        Value::U16(v) => write_uint(u128::from(v), length, out),
        Value::U32(v) => write_uint(u128::from(v), length, out),
        // The Layout check allows another length for an integer only.
        _ => out.resize(out.len() + usize::from(length), 0),
    }
}

/// Pads the set that starts at `set_start` to a multiple of 4 octets and writes its length.
fn pad_and_close_set(packet: &mut Vec<u8>, set_start: usize) {
    let pad = (4 - (packet.len() - set_start) % 4) % 4;
    packet.resize(packet.len() + pad, 0);
    let length = (packet.len() - set_start) as u16;
    packet[set_start + 2..set_start + 4].copy_from_slice(&length.to_be_bytes());
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::layout::compile::{FieldSpec, compile};
    use crate::cache::layout::table::LayoutFlowTable;
    use crate::common::TimeVal;
    use crate::packet_parser::ParsedPacket;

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

    fn keys() -> Vec<FieldSpec> {
        vec![
            field("proto", "protocolIdentifier", true),
            field("sip", "sourceIPv4Address", true),
            field("dip", "destinationIPv4Address", true),
            field("sport", "sourceTransportPort", true),
            field("dport", "destinationTransportPort", true),
        ]
    }

    fn uni_specs() -> Vec<FieldSpec> {
        let mut specs = keys();
        specs.push(field("octets", "octetDeltaCount", false));
        specs.push(sized(field("packets", "packetDeltaCount", false), 4));
        specs.push(field("tos", "ipClassOfService", false));
        specs.push(sized(field("flags", "tcpControlBits", false), 1));
        specs.push(field("start", "flowStartMilliseconds", false));
        specs.push(field("reason", "flowEndReason", false));
        specs
    }

    fn bi_specs() -> Vec<FieldSpec> {
        let mut specs = keys();
        specs.push(field("octets", "octetDeltaCount", false));
        specs.push(reverse("roctets", "octetDeltaCount"));
        specs.push(sized(field("flags", "tcpControlBits", false), 1));
        specs.push(sized(reverse("rflags", "tcpControlBits"), 1));
        specs
    }

    fn layout(specs: &[FieldSpec]) -> Layout {
        compile(specs, crate::cache::layout::compile::mode_by_reverse(specs))
            .expect("the Layout is valid")
    }

    fn encoder(specs: &[FieldSpec], version: u16) -> LayoutEncoder {
        LayoutEncoder::new(&layout(specs), 256, version).unwrap()
    }

    fn param() -> FlowTrackParameters {
        FlowTrackParameters {
            general_timeout: 3600,
            tcp_timeout: 3600,
            tcp_rst_timeout: 120,
            tcp_fin_timeout: 300,
            udp_timeout: 300,
            icmp_timeout: 300,
            ..Default::default()
        }
    }

    fn tcp(src: (&str, u16), dst: (&str, u16), flags: u8, secs: i64, usecs: i32) -> ParsedPacket {
        ParsedPacket {
            af: 2,
            protocol: 6,
            src_ip: src.0.parse().unwrap(),
            dst_ip: dst.0.parse().unwrap(),
            src_port: src.1,
            dst_port: dst.1,
            has_ports: true,
            tcp_flags: flags,
            tos: 0x10,
            timestamp: TimeVal {
                tv_sec: secs,
                tv_usec: usecs,
            },
            ..Default::default()
        }
    }

    const A: (&str, u16) = ("10.0.0.1", 1234);
    const B: (&str, u16) = ("10.0.0.2", 80);

    /// The flows that the packets make in a table of the Layout.
    fn flows_of(specs: &[FieldSpec], packets: &[(ParsedPacket, u32)]) -> Vec<LayoutFlow> {
        let mut table = LayoutFlowTable::new(&layout(specs));
        for (packet, octets) in packets {
            table.process(packet, *octets, &param());
        }
        let mut flows: Vec<LayoutFlow> = table.flows.into_values().collect();
        flows.sort_by_key(|f| f.flow_seq);
        flows
    }

    /// A clock that makes the Template due every `interval` messages.
    struct TestClock {
        left: i32,
        interval: i32,
    }

    impl TemplateClock for TestClock {
        fn due(&mut self) -> bool {
            self.left <= 0
        }
        fn sent(&mut self) {
            self.left = self.interval;
        }
        fn packet_done(&mut self) {
            self.left -= 1;
        }
    }

    fn clock(interval: i32) -> TestClock {
        TestClock { left: 0, interval }
    }

    fn be16(bytes: &[u8], at: usize) -> u16 {
        u16::from_be_bytes([bytes[at], bytes[at + 1]])
    }

    fn be32(bytes: &[u8], at: usize) -> u32 {
        u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap())
    }

    /// The sets (or flowsets) of a message: the set ID and the body.
    fn sets(message: &[u8], header_len: usize) -> Vec<(u16, Vec<u8>)> {
        let mut result = Vec::new();
        let mut at = header_len;
        while at < message.len() {
            let id = be16(message, at);
            let length = usize::from(be16(message, at + 2));
            assert!(length >= 4 && at + length <= message.len(), "set at {at}");
            assert_eq!(length % 4, 0, "the set is padded");
            result.push((id, message[at + 4..at + length].to_vec()));
            at += length;
        }
        result
    }

    fn build_counted(
        encoder: &LayoutEncoder,
        flows: &[LayoutFlow],
        max_payload: usize,
        clock: &mut TestClock,
        to_every: bool,
    ) -> (Vec<Message>, FlowTrackParameters, usize) {
        let mut param = param();
        let refs: Vec<&LayoutFlow> = flows.iter().collect();
        let mut sequence = 1;
        let (messages, exported) = encoder.build_packets(
            &refs,
            &mut param,
            clock,
            max_payload,
            to_every,
            &mut sequence,
        );
        (messages, param, exported)
    }

    fn build(
        encoder: &LayoutEncoder,
        flows: &[LayoutFlow],
        max_payload: usize,
        clock: &mut TestClock,
        to_every: bool,
    ) -> (Vec<Message>, FlowTrackParameters) {
        let (messages, param, _) = build_counted(encoder, flows, max_payload, clock, to_every);
        (messages, param)
    }

    /// The `(identifier, length, enterprise number)` of the fields of a Template Record.
    fn template_fields(body: &[u8], enterprise: bool) -> Vec<(u16, u16, Option<u32>)> {
        let count = usize::from(be16(body, 2));
        let mut at = 4;
        let mut fields = Vec::new();
        for _ in 0..count {
            let id = be16(body, at);
            let length = be16(body, at + 2);
            at += 4;
            if enterprise && id & ENTERPRISE_BIT != 0 {
                fields.push((id, length, Some(be32(body, at))));
                at += 4;
            } else {
                fields.push((id, length, None));
            }
        }
        fields
    }

    #[test]
    fn the_template_of_a_layout() {
        let e = encoder(&uni_specs(), 10);
        let mut packet = Vec::new();
        e.put_template(&mut packet);
        let sets = sets(&packet, 0);
        assert_eq!(sets.len(), 1);
        assert_eq!(sets[0].0, 2);
        assert_eq!(be16(&sets[0].1, 0), 256);
        let expected: Vec<(u16, u16, Option<u32>)> = [
            (4, 1),
            (8, 4),
            (12, 4),
            (7, 2),
            (11, 2),
            (1, 8),
            (2, 4),
            (5, 1),
            (6, 1),
            (152, 8),
            (136, 1),
        ]
        .into_iter()
        .map(|(id, length)| (id, length, None))
        .collect();
        assert_eq!(template_fields(&sets[0].1, true), expected);
    }

    #[test]
    fn a_data_record() {
        let e = encoder(&uni_specs(), 10);
        let flows = flows_of(
            &uni_specs(),
            &[
                (tcp(A, B, 0x02, 100, 250_000), 60),
                (tcp(A, B, 0x10, 105, 500_000), 1500),
            ],
        );
        let mut p = param();
        p.observation_domain_id = 77;
        let refs: Vec<&LayoutFlow> = flows.iter().collect();
        let mut sequence = 1;
        let (messages, _) =
            e.build_packets(&refs, &mut p, &mut clock(16), 1400, false, &mut sequence);
        assert_eq!(messages.len(), 1);
        let m = &messages[0].bytes;
        assert!(!messages[0].to_every_destination);
        // The header: version 10, the length, the sequence (no records before), the domain.
        assert_eq!(be16(m, 0), 10);
        assert_eq!(usize::from(be16(m, 2)), m.len());
        assert_eq!(be32(m, 8), 0);
        assert_eq!(be32(m, 12), 77);
        let sets = sets(m, 16);
        assert_eq!(sets.len(), 2);
        assert_eq!(sets[0].0, 2);
        assert_eq!(sets[1].0, 256);
        let mut expected = vec![6, 10, 0, 0, 1, 10, 0, 0, 2];
        expected.extend(1234u16.to_be_bytes());
        expected.extend(80u16.to_be_bytes());
        expected.extend(1560u64.to_be_bytes());
        expected.extend(2u32.to_be_bytes());
        expected.push(0x10);
        expected.push(0x12);
        expected.extend((100_250u64).to_be_bytes());
        expected.push(1);
        // The record, and the padding of the set to 4 octets.
        let record_len = expected.len();
        assert_eq!(&sets[1].1[..record_len], expected.as_slice());
        assert!(sets[1].1[record_len..].iter().all(|&b| b == 0));
        assert_eq!(p.records_sent, 1);
    }

    #[test]
    fn a_biflow_is_one_record_that_starts_from_the_initiator() {
        // B sends first, so the forward direction is B to A.
        let packets = [
            (tcp(B, A, 0x02, 1, 0), 60),
            (tcp(A, B, 0x12, 2, 0), 100),
            (tcp(B, A, 0x10, 3, 0), 40),
        ];
        let flows = flows_of(&bi_specs(), &packets);
        let mut e = encoder(&bi_specs(), 10);
        assert_eq!(e.record_mode, RecordMode::Single);
        let (messages, _) = build(&e, &flows, 1400, &mut clock(16), false);
        let sets = sets(&messages[0].bytes, 16);
        // The Template has the Reverse Information Elements: the enterprise bit and 29305.
        assert_eq!(
            template_fields(&sets[0].1, true)[5..],
            [
                (1, 8, None),
                (0x8001, 8, Some(REVERSE_ENTERPRISE_NUMBER)),
                (6, 1, None),
                (0x8006, 1, Some(REVERSE_ENTERPRISE_NUMBER)),
            ]
        );
        let mut expected = vec![6, 10, 0, 0, 2, 10, 0, 0, 1];
        expected.extend(80u16.to_be_bytes());
        expected.extend(1234u16.to_be_bytes());
        // Forward (B): 60 + 40 octets, SYN and ACK; reverse (A): 100 octets, SYN-ACK.
        expected.extend(100u64.to_be_bytes());
        expected.extend(100u64.to_be_bytes());
        expected.push(0x12);
        expected.push(0x12);
        assert_eq!(&sets[1].1[..expected.len()], expected.as_slice());

        // With the lower side as the forward direction, as the flows of the options do.
        e.orientation = Orientation::LowerSide;
        let (messages, _) = build(&e, &flows, 1400, &mut clock(16), false);
        let sets = super::tests::sets(&messages[0].bytes, 16);
        let mut expected = vec![6, 10, 0, 0, 1, 10, 0, 0, 2];
        expected.extend(1234u16.to_be_bytes());
        expected.extend(80u16.to_be_bytes());
        expected.extend(100u64.to_be_bytes());
        expected.extend(100u64.to_be_bytes());
        expected.push(0x12);
        expected.push(0x12);
        assert_eq!(&sets[1].1[..expected.len()], expected.as_slice());
    }

    #[test]
    fn a_split_table_makes_a_record_for_each_direction() {
        let flows = flows_of(
            &bi_specs(),
            &[(tcp(A, B, 0x02, 1, 0), 60), (tcp(B, A, 0x12, 2, 0), 100)],
        );
        let mut e = encoder(&bi_specs(), 10);
        e.record_mode = RecordMode::Split;
        let (messages, p) = build(&e, &flows, 1400, &mut clock(16), false);
        assert_eq!(p.records_sent, 2);
        let sets = sets(&messages[0].bytes, 16);
        let body = &sets[1].1;
        let record_len = e.record_len;
        // The first record has the lower side (A) as the source, the second has B.
        assert_eq!(&body[1..5], [10, 0, 0, 1]);
        assert_eq!(&body[record_len + 1..record_len + 5], [10, 0, 0, 2]);
        assert_eq!(body[9..11], 1234u16.to_be_bytes());
        assert_eq!(body[record_len + 9..record_len + 11], 80u16.to_be_bytes());
        // A direction without packets has no record.
        let flows = flows_of(&bi_specs(), &[(tcp(A, B, 0x02, 1, 0), 60)]);
        let (_, p) = build(&e, &flows, 1400, &mut clock(16), false);
        assert_eq!(p.records_sent, 1);
    }

    #[test]
    fn the_times_and_the_reduced_values() {
        let mut specs = keys();
        specs.retain(|s| s.name != "sport");
        specs.extend([
            field("a", "flowStartSysUpTime", false),
            field("b", "flowEndSysUpTime", false),
            field("c", "flowStartSeconds", false),
            field("d", "flowEndSeconds", false),
            field("e", "flowStartMilliseconds", false),
            field("f", "flowEndMilliseconds", false),
            // A value that does not fit is the largest one; one that fits is itself.
            sized(field("g", "sourceTransportPort", false), 1),
            sized(field("h", "destinationTransportPort", false), 1),
            // The element that this packet does not have.
            field("i", "sourceIPv6Address", false),
        ]);
        specs.retain(|s| s.name != "dport");
        let flows = flows_of(
            &specs,
            &[
                (tcp(A, B, 0, 1_000, 500_999), 60),
                (tcp(A, B, 0, 1_002, 1_000), 60),
            ],
        );
        let e = encoder(&specs, 10);
        let mut p = param();
        p.system_boot_time = TimeVal {
            tv_sec: 400,
            tv_usec: 0,
        };
        let refs: Vec<&LayoutFlow> = flows.iter().collect();
        let mut sequence = 1;
        let (messages, _) =
            e.build_packets(&refs, &mut p, &mut clock(16), 1400, false, &mut sequence);
        let body = &sets(&messages[0].bytes, 16)[1].1;
        let mut expected = vec![6, 10, 0, 0, 1, 10, 0, 0, 2];
        expected.extend(600_500u32.to_be_bytes());
        expected.extend(602_001u32.to_be_bytes());
        expected.extend(1_000u32.to_be_bytes());
        expected.extend(1_002u32.to_be_bytes());
        expected.extend(1_000_500u64.to_be_bytes());
        expected.extend(1_002_001u64.to_be_bytes());
        // 1234 does not fit in one octet, and 80 does.
        expected.push(255);
        expected.push(80);
        // No value: zeros.
        expected.extend([0; 16]);
        assert_eq!(&body[..expected.len()], expected.as_slice());
    }

    #[test]
    fn the_messages_are_cut_at_the_size_and_numbered_by_the_records_before() {
        let specs = uni_specs();
        let e = encoder(&specs, 10);
        let packets: Vec<(ParsedPacket, u32)> = (0..40)
            .map(|i| (tcp(("10.0.0.1", 2000 + i), B, 0x10, 1, 0), 60))
            .collect();
        let flows = flows_of(&specs, &packets);
        assert_eq!(flows.len(), 40);
        let (messages, p) = build(&e, &flows, 300, &mut clock(1000), false);
        assert!(messages.len() > 2);
        let mut before = 0u32;
        let mut records = 0;
        for (index, message) in messages.iter().enumerate() {
            let m = &message.bytes;
            assert!(m.len() <= 300, "message {index} has {} octets", m.len());
            assert_eq!(usize::from(be16(m, 2)), m.len());
            assert_eq!(be32(m, 8), before, "message {index}");
            let sets = sets(m, 16);
            // The Template is in the first message only.
            let templates = sets.iter().filter(|(id, _)| *id == 2).count();
            assert_eq!(templates, usize::from(index == 0), "message {index}");
            let data: usize = sets
                .iter()
                .filter(|(id, _)| *id == 256)
                .map(|(_, body)| body.len() / e.record_len)
                .sum();
            before += data as u32;
            records += data;
        }
        assert_eq!(records, 40);
        assert_eq!(p.records_sent, 40);
        assert_eq!(p.flows_dropped, 0);
    }

    #[test]
    fn the_template_is_sent_again_when_the_clock_says_so() {
        let e = encoder(&uni_specs(), 10);
        let packets: Vec<(ParsedPacket, u32)> = (0..40)
            .map(|i| (tcp(("10.0.0.1", 2000 + i), B, 0x10, 1, 0), 60))
            .collect();
        let flows = flows_of(&uni_specs(), &packets);
        let (messages, _) = build(&e, &flows, 300, &mut clock(2), false);
        let has_template: Vec<bool> = messages
            .iter()
            .map(|m| sets(&m.bytes, 16).iter().any(|(id, _)| *id == 2))
            .collect();
        assert!(messages.len() >= 4);
        for (index, has) in has_template.iter().enumerate() {
            assert_eq!(*has, index % 2 == 0, "message {index}");
        }
    }

    #[test]
    fn the_template_goes_to_every_destination_when_the_flows_are_shared() {
        let e = encoder(&uni_specs(), 10);
        let flows = flows_of(&uni_specs(), &[(tcp(A, B, 0x10, 1, 0), 60)]);
        let (messages, p) = build(&e, &flows, 1400, &mut clock(16), true);
        assert_eq!(messages.len(), 2);
        assert!(messages[0].to_every_destination);
        let sets0 = sets(&messages[0].bytes, 16);
        assert_eq!(sets0.len(), 1);
        assert_eq!(sets0[0].0, 2);
        assert!(!messages[1].to_every_destination);
        let sets1 = sets(&messages[1].bytes, 16);
        assert_eq!(sets1.len(), 1);
        assert_eq!(sets1[0].0, 256);
        // The Template Message has no Data Record, so the Data Message has the sequence 0.
        assert_eq!(be32(&messages[1].bytes, 8), 0);
        assert_eq!(p.records_sent, 1);
    }

    #[test]
    fn netflow_v9() {
        let mut specs = keys();
        specs.push(field("octets", "octetDeltaCount", false));
        specs.push(sized(field("packets", "packetDeltaCount", false), 4));
        specs.push(field("tos", "ipClassOfService", false));
        specs.push(sized(field("flags", "tcpControlBits", false), 1));
        specs.push(field("start", "flowStartSysUpTime", false));
        specs.push(field("end", "flowEndSysUpTime", false));
        let e = encoder(&specs, 9);
        let flows = flows_of(&specs, &[(tcp(A, B, 0x10, 1, 0), 60)]);
        let mut p = param();
        let refs: Vec<&LayoutFlow> = flows.iter().collect();
        let mut sequence = 7;
        let (messages, _) =
            e.build_packets(&refs, &mut p, &mut clock(16), 1400, false, &mut sequence);
        let m = &messages[0].bytes;
        assert_eq!(be16(m, 0), 9);
        // The count is of the Template Record and the Data Record.
        assert_eq!(be16(m, 2), 2);
        assert_eq!(be32(m, 12), 7);
        assert_eq!(sequence, 8);
        let sets = sets(m, 20);
        assert_eq!(sets[0].0, 0);
        assert_eq!(sets[1].0, 256);
        // v9 has no enterprise bit, and the fields are the same.
        assert_eq!(template_fields(&sets[0].1, false).len(), 11);
    }

    #[test]
    fn what_netflow_v9_cannot_export() {
        let large = LayoutEncoder::new(&layout(&uni_specs()), 256, 9);
        // flowStartMilliseconds is 152.
        assert!(large.is_err());
    }

    #[test]
    fn the_first_message_has_the_template_and_the_count_of_messages_decides_the_rest() {
        let mut clock = LayoutClock::new();
        assert!(clock.due());
        clock.sent();
        for _ in 0..template_refresh_packets() - 1 {
            clock.packet_done();
            assert!(!clock.due());
        }
        clock.packet_done();
        assert!(clock.due());
    }

    #[test]
    fn a_layout_keeps_its_own_state() {
        let mut first = LayoutClock::new();
        let mut second = LayoutClock::new();
        first.sent();
        assert!(!first.due());
        assert!(second.due());
    }

    #[test]
    fn a_request_to_send_again_makes_every_template_due() {
        let mut clock = LayoutClock::new();
        clock.sent();
        assert!(!clock.due());
        clock.resend_seen = clock.resend_seen.wrapping_sub(1);
        assert!(clock.due());
        clock.sent();
        assert!(!clock.due());
    }

    #[test]
    fn only_the_flows_that_are_in_a_message_are_counted_as_exported() {
        let e = encoder(&uni_specs(), 10);
        let flows = flows_of(
            &uni_specs(),
            &[(tcp(A, B, 0x10, 100, 0), 60), (tcp(B, A, 0x10, 101, 0), 60)],
        );
        let (_, p, exported) = build_counted(&e, &flows, 1400, &mut clock(16), false);
        assert_eq!((exported, p.flows_dropped), (2, 0));
        // A record does not fit in a message of this size: the flows are dropped.
        let (_, p, exported) = build_counted(&e, &flows, 40, &mut clock(16), false);
        assert_eq!((exported, p.flows_dropped), (0, 2));
    }

    #[test]
    fn a_bidirectional_layout_without_a_reverse_field_makes_a_record_for_each_direction() {
        use crate::cache::layout::compile::TableMode;
        let layout = compile(&uni_specs(), TableMode::Bi).unwrap();
        let e = LayoutEncoder::new(&layout, 256, 10).unwrap();
        assert_eq!(e.record_mode, RecordMode::Split);
        let mut table = LayoutFlowTable::new(&layout);
        table.process(&tcp(A, B, 0x02, 1, 0), 60, &param());
        table.process(&tcp(B, A, 0x12, 2, 0), 100, &param());
        // Both directions are one flow, and it has a record for each direction.
        assert_eq!(table.flows.len(), 1);
        let flows: Vec<LayoutFlow> = table.flows.into_values().collect();
        let (_, p) = build(&e, &flows, 1400, &mut clock(16), false);
        assert_eq!(p.records_sent, 2);
    }

    #[test]
    fn a_unidirectional_layout_with_a_reverse_field_has_one_record_and_the_reverse_is_zero() {
        use crate::cache::layout::compile::TableMode;
        let layout = compile(&bi_specs(), TableMode::Uni).unwrap();
        assert_eq!(layout.warnings.len(), 2, "{:?}", layout.warnings);
        let e = LayoutEncoder::new(&layout, 256, 10).unwrap();
        assert_eq!(e.record_mode, RecordMode::Single);
        let mut table = LayoutFlowTable::new(&layout);
        table.process(&tcp(A, B, 0x02, 1, 0), 60, &param());
        table.process(&tcp(B, A, 0x12, 2, 0), 100, &param());
        // The directions are two flows, and each has one record with 0 as its Reverse values.
        assert_eq!(table.flows.len(), 2);
        let mut flows: Vec<LayoutFlow> = table.flows.into_values().collect();
        flows.sort_by_key(|f| f.flow_seq);
        let (messages, p) = build(&e, &flows, 1400, &mut clock(16), false);
        assert_eq!(p.records_sent, 2);
        let sets = sets(&messages[0].bytes, 16);
        let record = &sets[1].1[..e.record_len];
        // bi_specs() ends with octets, reverse octets, flags and reverse flags (8 + 8 + 1 + 1).
        let tail = &record[e.record_len - 18..];
        assert_eq!(u64::from_be_bytes(tail[..8].try_into().unwrap()), 60);
        assert_eq!(u64::from_be_bytes(tail[8..16].try_into().unwrap()), 0);
        assert_eq!(tail[17], 0);
    }

    #[test]
    fn an_ipv4_flow_is_exported_in_the_ipv6_elements_with_the_mapped_addresses() {
        use crate::cache::layout::compile::{Settings, TableMode};
        let specs = vec![
            field("proto", "protocolIdentifier", true),
            field("sip", "sourceIPv6Address", true),
            field("dip", "destinationIPv6Address", true),
            field("octets", "octetDeltaCount", false),
        ];
        let settings = Settings {
            mode: TableMode::Uni,
            ipv4_map_ipv6: true,
            icmp_type_code_as_destination_transport_port: false,
        };
        let layout = compile(&specs, settings).unwrap();
        let e = LayoutEncoder::new(&layout, 256, 10).unwrap();
        // The address family that the table adds to the key is not a field of the record.
        assert_eq!(e.record_len, 1 + 16 + 16 + 8);
        let mut table = LayoutFlowTable::new(&layout);
        table.process(&tcp(A, B, 0x02, 1, 0), 60, &param());
        let flows: Vec<LayoutFlow> = table.flows.into_values().collect();
        let (messages, p) = build(&e, &flows, 1400, &mut clock(16), false);
        assert_eq!(p.records_sent, 1);
        let mapped: std::net::Ipv6Addr = "::ffff:10.0.0.1".parse().unwrap();
        let bytes = &messages[0].bytes;
        assert!(bytes.windows(16).any(|w| w == mapped.octets()));
    }
}
