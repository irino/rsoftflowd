// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The Template and the Data Records of a Cache with a Layout
//! (`doc/deprecated/GOFLOWD-CACHE-LAYOUT-DESIGN.en.md`, 4.8).
//!
//! [`LayoutEncoder`] makes the Template Record of a Layout and the Data Records of its flows.
//! [`LayoutEncoder::build_packets`] puts them into IPFIX Messages (or NetFlow v9 Export
//! Packets) and does not send anything, so that the bytes can be tested; [`send_layout_flows`]
//! sends them.

use crate::cache::layout::compile::{
    AGGREGATES, Field, Layout, REVERSE_ENTERPRISE_NUMBER, VARIABLE_LENGTH,
};
use crate::cache::layout::extract::Value;
use crate::cache::layout::pairs::counterpart;
use crate::cache::layout::preset::{PresetOptions, preset_layout};
use crate::cache::layout::table::{LayoutFlow, firsts, largest};
use crate::common::{FlowTrackParameters, TrackLevel};
use crate::exporter::NetflowTarget;
use crate::exporter::export_common::write_exporter_address;
use crate::exporter::export_common::{
    IPFIX_FLOWDIRECTION_EGRESS, IPFIX_FLOWDIRECTION_INGRESS, IPFIX_OPTION_TEMPLATE_SET_ID,
    IPFIX_TEMPLATE_SET_ID, NETFLOW9_OPTION_TEMPLATE_SET_ID, NETFLOW9_TEMPLATE_SET_ID,
    conv_unix_to_ntp, export_build_flow_header, interface_name_field,
    ipfix_get_max_l4_payload_size, ipfix_idle_templates, template_initial_count,
    template_refresh_packets, template_refresh_seconds, template_resend_generation,
};
use crate::exporter::report::SequenceCounters;

/// The first Template ID that a Layout can have (RFC 7011: 256 and up are Data Sets).
pub const FIRST_TEMPLATE_ID: u16 = 256;

/// The bit of the Information Element identifier that says that an enterprise number follows.
const ENTERPRISE_BIT: u16 = 0x8000;

/// The largest Information Element number of NetFlow v9 (RFC 3954 has no enterprise numbers
/// and the registry keeps 1 to 127 for it), and the elements above it that are allowed: the
/// exporter of the command line also exports `icmpTypeCodeIPv6` (139) with NetFlow v9.
const NETFLOW9_LAST_ELEMENT: u16 = 127;
const NETFLOW9_ALLOWED_ABOVE_LAST: [u16; 2] = [136, 139];

/// Whether NetFlow v9 can carry the Information Element `id`.
fn netflow9_has(id: u16) -> bool {
    id <= NETFLOW9_LAST_ELEMENT || NETFLOW9_ALLOWED_ABOVE_LAST.contains(&id)
}

/// The Templates of a Layout, by what its flows are: IPv4, ICMP (of IPv4), IPv6, ICMPv6.  A
/// Layout that is not split has the first one only.
const IPV4: usize = 0;
const ICMPV4: usize = 1;
const IPV6: usize = 2;
const ICMPV6: usize = 3;

/// `ipVersion` and `protocolIdentifier`, which tell the Template of a flow.
const IP_VERSION: u16 = 60;
const PROTOCOL_IDENTIFIER: u16 = 4;
const IPPROTO_ICMP: u8 = 1;
const IPPROTO_ICMPV6: u8 = 58;

/// The Template IDs of the Templates of a Layout, in the order IPv4, ICMP, IPv6, ICMPv6,
/// and the Option Template ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TemplateIds {
    pub ids: [u16; 4],
    pub option_id: u16,
}

impl TemplateIds {
    /// `base`, `base + 1`, `base + 2` and `base + 3`, with option ID `256`.
    pub const fn consecutive(base: u16) -> Self {
        TemplateIds {
            ids: [base, base + 1, base + 2, base + 3],
            option_id: 256,
        }
    }

    /// The IDs that the exporter of the command line has (and the Preset keeps).
    pub const SOFTFLOWD: TemplateIds = TemplateIds {
        ids: [
            crate::exporter::export_common::IPFIX_SOFTFLOWD_V4_TEMPLATE_ID,
            crate::exporter::export_common::IPFIX_SOFTFLOWD_ICMPV4_TEMPLATE_ID,
            crate::exporter::export_common::IPFIX_SOFTFLOWD_V6_TEMPLATE_ID,
            crate::exporter::export_common::IPFIX_SOFTFLOWD_ICMPV6_TEMPLATE_ID,
        ],
        option_id: crate::exporter::export_common::IPFIX_SOFTFLOWD_OPTION_TEMPLATE_ID,
    };
}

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
    /// The IPv4 address that a key field of 16 octets has as an IPv4-mapped address: its last 4
    /// octets.
    KeyIpv4 {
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
    StartMicroseconds,
    EndMicroseconds,
    StartNanoseconds,
    EndNanoseconds,
    IngressInterface,
    EgressInterface,
    FlowDirection {
        src_mac: Option<usize>,
        dst_mac: Option<usize>,
    },
    EndReason,
    /// A packet section of a Packet Report, by its Information Element.
    Section(u16),
    FrameSize,
    SelectionSequence,
    /// `digestHashValue`: the place of the digest.
    Digest(usize),
}

#[derive(Clone, Debug)]
struct EncodedField {
    id: u16,
    reverse: bool,
    length: u16,
    /// The most octets of a variable-length field.
    max_octets: u16,
    source: Source,
}

/// One Template and its Data Records.
#[derive(Clone, Debug)]
struct Variant {
    template_id: u16,
    fields: Vec<EncodedField>,
    record_len: usize,
}

impl Variant {
    /// The Template of the kind `index` of flow, from the fields of the Layout.
    ///
    /// - IPv4 flows of a Layout that holds IPv4 in the IPv6 address elements have the IPv4 ones
    ///   (8 and 12, from the mapped addresses).
    /// - ICMP flows have `icmpTypeCodeIPv4` (32) or `icmpTypeCodeIPv6` (139) in place of
    ///   `destinationTransportPort`, and have not `sourceTransportPort` (it is 0) and
    ///   `tcpControlBits`: the Templates of the exporter of the command line.
    fn new(template_id: u16, index: usize, ipv4_mapped: bool, fields: &[EncodedField]) -> Self {
        let v4 = index == IPV4 || index == ICMPV4;
        let icmp = index == ICMPV4 || index == ICMPV6;
        let mut out = Vec::with_capacity(fields.len());
        for field in fields {
            let mut field = field.clone();
            if ipv4_mapped && v4 && (field.id == 27 || field.id == 28) {
                field.id = if field.id == 27 { 8 } else { 12 };
                field.length = 4;
                if let Source::Key {
                    offset,
                    counterpart,
                } = field.source
                {
                    field.source = Source::KeyIpv4 {
                        offset,
                        counterpart,
                    };
                }
            }
            if icmp {
                if field.reverse {
                    continue;
                }
                match field.id {
                    6 | 7 => continue,
                    11 => field.id = if v4 { 32 } else { 139 },
                    _ => {}
                }
            }
            out.push(field);
        }
        // The longest record: a variable-length field has up to 3 octets of length.
        let record_len = out
            .iter()
            .map(|f| {
                if f.length == VARIABLE_LENGTH {
                    3 + usize::from(f.max_octets)
                } else {
                    usize::from(f.length)
                }
            })
            .sum();
        Variant {
            template_id,
            fields: out,
            record_len,
        }
    }
}

/// How the Template of a flow is found in its key.
#[derive(Clone, Copy, Debug)]
struct Axes {
    /// Where `ipVersion` is in the key: IPv4 flows have the IPv4 address elements (the Layout
    /// has the IPv6 ones, `ipv4MapIPv6`).
    family_offset: Option<usize>,
    /// The Template when the flows have no family: IPV4 or IPV6.
    base_family: usize,
    /// Where `protocolIdentifier` is in the key: ICMP flows have `icmpTypeCodeIPv4` or
    /// `icmpTypeCodeIPv6` in place of the ports.
    protocol_offset: Option<usize>,
}

/// The Templates and the encoder of the records of one Layout.
///
/// A Layout that has `ipv4MapIPv6` or `icmpTypeCodeAsDestinationTransportPort` holds IPv4 in the
/// IPv6 address elements, and the type and the code of ICMP in `destinationTransportPort`.  With
/// `split`, such flows are exported by the Information Elements of the IETF, in up to four
/// Templates: IPv4 or IPv6, and ICMP or not.  A collector is told right, as the exporter of the
/// command line does; the Layout of the file is the one of the Cache.
#[derive(Clone, Debug)]
pub struct LayoutEncoder {
    /// 9 (NetFlow v9) or 10 (IPFIX).
    pub version: u16,
    pub record_mode: RecordMode,
    pub orientation: Orientation,
    /// The interface index for `ingressInterface` (10) and `egressInterface` (14).
    pub if_index: u32,
    /// The Template ID for Options Template / Data.
    pub option_template_id: u16,
    /// The largest L4 payload of a message of this Exporting Process; `None` for the one of
    /// `--max-l4-payload-size`.
    pub max_payload: Option<usize>,
    /// The Report Interpretation of the Packet Reports, which goes with the IPFIX Templates.
    pub report: Option<Box<crate::exporter::report::Report>>,
    /// By IPV4, ICMPV4, IPV6, ICMPv6; a Layout that is not split has the first only.
    variants: [Option<Variant>; 4],
    /// `None` when the Layout is not split.
    axes: Option<Axes>,
}

impl LayoutEncoder {
    /// Makes the encoder.  NetFlow v9 has no enterprise numbers, so a Layout with a Reverse
    /// Information Element, or with an element above 127 (but `icmpTypeCodeIPv6`), cannot be
    /// exported with it.
    ///
    /// With `split` (`splitSharedInformationElements` of the Exporting Process), a Layout that
    /// holds IPv4 in the IPv6 address elements, or ICMP in `destinationTransportPort`, has a
    /// Template for each kind of flow.  The split of ICMP needs `protocolIdentifier` as a flow
    /// key to tell the flows, and the split of the family needs `ipv4MapIPv6`; a Layout that has
    /// neither is not split, and has the first ID only.
    pub fn new(
        layout: &Layout,
        ids: TemplateIds,
        version: u16,
        split: bool,
    ) -> Result<Self, String> {
        if version != 9 && version != 10 {
            return Err(format!("version {version} has no templates"));
        }
        if let Some(id) = ids
            .ids
            .iter()
            .chain(std::iter::once(&ids.option_id))
            .find(|&&id| id < FIRST_TEMPLATE_ID)
        {
            return Err(format!("template ID {id} is below 256"));
        }
        if version == 9
            && let Some(field) = layout
                .fields
                .iter()
                .find(|f| f.reverse || !netflow9_has(f.ie.id))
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
            offset += usize::from(field.length);
        }
        let place_of = |id: u16| key_places.iter().find(|&&(k, _)| k == id).map(|&(_, o)| o);
        let fields: Vec<EncodedField> = layout
            .fields
            .iter()
            .map(|field| EncodedField {
                id: field.ie.id,
                reverse: field.reverse,
                length: field.length,
                max_octets: field.max_octets,
                source: source_of(field, &firsts, &place_of),
            })
            .collect();
        let mut digests = 0;
        let fields: Vec<EncodedField> = fields
            .into_iter()
            .map(|mut field| {
                if let Source::Digest(place) = &mut field.source {
                    *place = digests;
                    digests += 1;
                }
                field
            })
            .collect();
        let has = |ids: [u16; 2]| layout.fields.iter().any(|f| ids.contains(&f.ie.id));
        let (has_v4, has_v6) = (has([8, 12]), has([27, 28]));
        // The table adds `ipVersion` after the keys of the Layout when it is not one of them.
        let family_offset = layout
            .ipv4_map_ipv6
            .then(|| place_of(IP_VERSION).unwrap_or(offset));
        let protocol_offset = (layout.icmp_type_code_as_destination_transport_port
            && layout.fields.iter().any(|f| f.ie.id == 11))
        .then(|| place_of(PROTOCOL_IDENTIFIER))
        .flatten();
        let axes = Axes {
            family_offset,
            base_family: if has_v6 && !has_v4 { IPV6 } else { IPV4 },
            protocol_offset,
        };
        let mut variants: [Option<Variant>; 4] = [None, None, None, None];
        let split = split && (family_offset.is_some() || protocol_offset.is_some());
        if split {
            let both = family_offset.is_some();
            // Which Templates there can be: IPv4 and IPv6 flows, and ICMP flows of the families.
            let can_v4 = both || axes.base_family == IPV4;
            let can_v6 = both || has_v6 || !has_v4;
            let mut wanted = Vec::new();
            if can_v4 {
                wanted.push(IPV4);
            }
            if can_v6 {
                wanted.push(IPV6);
            }
            if protocol_offset.is_some() {
                if can_v4 {
                    wanted.push(ICMPV4);
                }
                if can_v6 {
                    wanted.push(ICMPV6);
                }
            }
            for index in wanted {
                let variant = Variant::new(ids.ids[index], index, family_offset.is_some(), &fields);
                if version == 9
                    && let Some(field) = variant.fields.iter().find(|f| !netflow9_has(f.id))
                {
                    return Err(format!(
                        "Information Element {} cannot be exported with NetFlow v9",
                        field.id
                    ));
                }
                variants[index] = Some(variant);
            }
        } else {
            variants[0] = Some(Variant::new(ids.ids[0], IPV4, false, &fields));
        }
        Ok(LayoutEncoder {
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
            if_index: 0,
            option_template_id: ids.option_id,
            max_payload: None,
            report: None,
            variants,
            axes: split.then_some(axes),
        })
    }

    /// The octets of a Data Record of the longest Template.
    pub fn record_len(&self) -> usize {
        self.variants
            .iter()
            .flatten()
            .map(|v| v.record_len)
            .max()
            .unwrap_or(0)
    }

    /// The Template of `flow`: its index in `variants`.
    fn variant_of(&self, flow: &LayoutFlow) -> usize {
        let Some(axes) = &self.axes else {
            return 0;
        };
        let is_v6 = match axes.family_offset {
            Some(offset) => flow.key[offset] == 6,
            None => axes.base_family == IPV6,
        };
        let proto = axes.protocol_offset.map(|o| flow.key[o]);
        let wanted = if is_v6 {
            if proto == Some(IPPROTO_ICMPV6) {
                ICMPV6
            } else {
                IPV6
            }
        } else if proto == Some(IPPROTO_ICMP) {
            ICMPV4
        } else {
            IPV4
        };
        if self.variants[wanted].is_some() {
            return wanted;
        }
        // The Layout has no such Template (an ICMP flow of a family that the Layout cannot
        // have): the one that its family has.
        let family = if is_v6 { IPV6 } else { IPV4 };
        if self.variants[family].is_some() {
            family
        } else {
            self.variants.iter().position(Option::is_some).unwrap_or(0)
        }
    }

    /// Appends the Template Set that holds the Template Records (RFC 7011 section 3.4.1, RFC
    /// 3954 section 5.2).  Returns how many Template Records.
    pub fn put_template(&self, packet: &mut Vec<u8>) -> usize {
        let param = FlowTrackParameters::default();
        let mut records = 0;
        for (set, count, _is_option_data) in self.template_sets(usize::MAX, &param) {
            packet.extend_from_slice(&set);
            records += count;
        }
        records
    }

    /// The Template Sets, each of at most `room` octets, with their numbers of Template
    /// Records and whether it is an option data set.  A record that is larger than `room` has a Set of its own.
    fn template_sets(
        &self,
        room: usize,
        param: &FlowTrackParameters,
    ) -> Vec<(Vec<u8>, usize, bool)> {
        let set_id = if self.version == 10 {
            IPFIX_TEMPLATE_SET_ID
        } else {
            NETFLOW9_TEMPLATE_SET_ID
        };
        let mut header = set_id.to_be_bytes().to_vec();
        header.extend_from_slice(&0u16.to_be_bytes());
        let mut sets = Vec::new();
        let mut set = header.clone();
        let mut records = 0;
        for variant in self.variants.iter().flatten() {
            let mut record = Vec::new();
            record.extend_from_slice(&variant.template_id.to_be_bytes());
            record.extend_from_slice(&(variant.fields.len() as u16).to_be_bytes());
            for field in &variant.fields {
                if field.reverse {
                    record.extend_from_slice(&(field.id | ENTERPRISE_BIT).to_be_bytes());
                    record.extend_from_slice(&field.length.to_be_bytes());
                    record.extend_from_slice(&REVERSE_ENTERPRISE_NUMBER.to_be_bytes());
                } else {
                    record.extend_from_slice(&field.id.to_be_bytes());
                    record.extend_from_slice(&field.length.to_be_bytes());
                }
            }
            // The Set is padded to a multiple of 4 octets at the end.
            if records > 0 && set.len() + record.len() + 3 > room {
                pad_and_close_set(&mut set, 0);
                sets.push((std::mem::replace(&mut set, header.clone()), records, false));
                records = 0;
            }
            set.extend_from_slice(&record);
            records += 1;
        }
        pad_and_close_set(&mut set, 0);
        sets.push((set, records, false));

        // Add Option Template and Option Data
        let mut opt_set = Vec::new();
        if self.version == 9 {
            // NetFlow v9 Option Template (Set ID: 1)
            let opt_tmpl_start = 0;
            opt_set.extend_from_slice(&NETFLOW9_OPTION_TEMPLATE_SET_ID.to_be_bytes());
            opt_set.extend_from_slice(&0u16.to_be_bytes());
            opt_set.extend_from_slice(&self.option_template_id.to_be_bytes());
            opt_set.extend_from_slice(&4u16.to_be_bytes()); // scope_length
            opt_set.extend_from_slice(&12u16.to_be_bytes()); // option_length (3 fields * 4 = 12)

            opt_set.extend_from_slice(&2u16.to_be_bytes()); // scope: interface
            opt_set.extend_from_slice(&4u16.to_be_bytes());

            opt_set.extend_from_slice(&34u16.to_be_bytes()); // samplingInterval
            opt_set.extend_from_slice(&4u16.to_be_bytes());
            opt_set.extend_from_slice(&35u16.to_be_bytes()); // samplingAlgorithm
            opt_set.extend_from_slice(&1u16.to_be_bytes());
            opt_set.extend_from_slice(&82u16.to_be_bytes()); // interfaceName
            opt_set.extend_from_slice(&16u16.to_be_bytes());

            pad_and_close_set(&mut opt_set, opt_tmpl_start);
            sets.push((opt_set, 1, false));

            // NetFlow v9 Option Data Record (Set ID: 256)
            let mut opt_data_set = Vec::new();
            let opt_data_start = 0;
            opt_data_set.extend_from_slice(&self.option_template_id.to_be_bytes());
            opt_data_set.extend_from_slice(&0u16.to_be_bytes());

            opt_data_set.extend_from_slice(&self.if_index.to_be_bytes());
            let rate = if param.sample_rate > 1 {
                param.sample_rate
            } else {
                1
            };
            opt_data_set.extend_from_slice(&rate.to_be_bytes());
            opt_data_set.push(1); // samplingAlgorithm: deterministic (1)
            opt_data_set.extend_from_slice(&interface_name_field(&param.interface_name));

            pad_and_close_set(&mut opt_data_set, opt_data_start);
            sets.push((opt_data_set, 1, true));
        } else {
            // IPFIX Option Template (Set ID: 3)
            let opt_tmpl_start = 0;
            opt_set.extend_from_slice(&IPFIX_OPTION_TEMPLATE_SET_ID.to_be_bytes());
            opt_set.extend_from_slice(&0u16.to_be_bytes());
            opt_set.extend_from_slice(&self.option_template_id.to_be_bytes());
            opt_set.extend_from_slice(&10u16.to_be_bytes());
            opt_set.extend_from_slice(&1u16.to_be_bytes());

            opt_set.extend_from_slice(&143u16.to_be_bytes()); // meteringProcessId
            opt_set.extend_from_slice(&4u16.to_be_bytes());

            let opt_fields: [(u16, u16); 9] = [
                (160, 8),  // systemInitTimeMilliseconds
                (305, 4),  // samplingPacketInterval
                (306, 4),  // samplingPacketSpace
                (304, 2),  // selectorAlgorithm
                (82, 16),  // interfaceName
                (130, 4),  // exporterIPv4Address
                (131, 16), // exporterIPv6Address
                (403, 4),  // originalExporterIPv4Address
                (404, 16), // originalExporterIPv6Address
            ];
            for (ie, len) in opt_fields {
                opt_set.extend_from_slice(&ie.to_be_bytes());
                opt_set.extend_from_slice(&len.to_be_bytes());
            }
            pad_and_close_set(&mut opt_set, opt_tmpl_start);
            sets.push((opt_set, 1, false));

            // IPFIX Option Data Record (Set ID: 256)
            let mut opt_data_set = Vec::new();
            let opt_data_start = 0;
            opt_data_set.extend_from_slice(&self.option_template_id.to_be_bytes());
            opt_data_set.extend_from_slice(&0u16.to_be_bytes());

            let pid = std::process::id();
            opt_data_set.extend_from_slice(&pid.to_be_bytes());

            let boot_ms = (param.system_boot_time.tv_sec as u64) * 1000
                + (param.system_boot_time.tv_usec as u64) / 1000;
            opt_data_set.extend_from_slice(&boot_ms.to_be_bytes());

            let interval: u32 = 1;
            let space = if param.sample_rate > 0 {
                param.sample_rate - 1
            } else {
                0
            };
            opt_data_set.extend_from_slice(&interval.to_be_bytes());
            opt_data_set.extend_from_slice(&space.to_be_bytes());

            opt_data_set.extend_from_slice(&1u16.to_be_bytes());
            opt_data_set.extend_from_slice(&interface_name_field(&param.interface_name));

            let mut exporter_addr = [0u8; 4 + 16 + 4 + 16];
            for (offset, length) in [(0, 4), (4, 16), (20, 4), (24, 16)] {
                write_exporter_address(
                    &param.exporter_addrs,
                    &mut exporter_addr[offset..offset + length],
                    length,
                );
            }
            opt_data_set.extend_from_slice(&exporter_addr);

            pad_and_close_set(&mut opt_data_set, opt_data_start);
            sets.push((opt_data_set, 1, true));
        }

        if self.version == 10
            && let Some(report) = &self.report
        {
            sets.extend(report.sets());
        }
        sets
    }

    /// The sides that are the forward direction of the records of `flow`.
    fn forward_sides(&self, flow: &LayoutFlow) -> Vec<usize> {
        let variant = self.variant_of(flow);
        let is_icmp = variant == ICMPV4 || variant == ICMPV6;
        let mode = if is_icmp {
            RecordMode::Split
        } else {
            self.record_mode
        };
        match mode {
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
        let variant = self.variants[self.variant_of(flow)]
            .as_ref()
            .expect("the Template of a flow exists");
        // The packet sections of a record are cut to what a message has room for: the record
        // without them, the message header, the Set header and its padding, and 3 octets of
        // length for each.
        let mut room = self
            .max_payload
            .unwrap_or_else(ipfix_get_max_l4_payload_size)
            .saturating_sub(
                16 + 4
                    + 3
                    + variant
                        .fields
                        .iter()
                        .map(|f| {
                            if f.length == VARIABLE_LENGTH {
                                3
                            } else {
                                usize::from(f.length)
                            }
                        })
                        .sum::<usize>(),
            );
        for field in &variant.fields {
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
                Source::KeyIpv4 {
                    offset,
                    counterpart,
                } => {
                    let offset = match counterpart {
                        Some(other) if forward == 1 => other,
                        _ => offset,
                    };
                    out.extend_from_slice(&flow.key[offset + 12..offset + 16]);
                }
                Source::Octets => write_uint(u128::from(flow.octets[side]), length, out),
                Source::Packets => write_uint(u128::from(flow.packets[side]), length, out),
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
                Source::StartMicroseconds => write_uint(microseconds(flow.flow_start), length, out),
                Source::EndMicroseconds => write_uint(microseconds(flow.flow_last), length, out),
                Source::StartNanoseconds => write_uint(nanoseconds(flow.flow_start), length, out),
                Source::EndNanoseconds => write_uint(nanoseconds(flow.flow_last), length, out),
                Source::IngressInterface | Source::EgressInterface => {
                    let interface = flow.interface.unwrap_or(self.if_index);
                    write_uint(u128::from(interface), length, out)
                }
                Source::FlowDirection { src_mac, dst_mac } => {
                    out.push(flow_direction(flow, forward, src_mac, dst_mac, param))
                }
                Source::EndReason => out.push(flow.flow_end_reason),
                Source::Section(id) => {
                    let section = flow.report.as_deref().map_or(&[][..], |r| match id {
                        313 => &r.ip_header,
                        314 => &r.ip_payload,
                        316 => &r.mpls_stack,
                        317 => &r.mpls_payload,
                        _ => &r.frame,
                    });
                    let section = &section[..section.len().min(room)];
                    room -= section.len();
                    write_variable(section, out);
                }
                Source::FrameSize => write_uint(
                    u128::from(flow.report.as_deref().map_or(0, |r| r.frame_size)),
                    length,
                    out,
                ),
                Source::SelectionSequence => write_uint(
                    u128::from(flow.report.as_deref().map_or(0, |r| r.selection_sequence)),
                    length,
                    out,
                ),
                Source::Digest(place) => write_uint(
                    u128::from(
                        flow.report
                            .as_deref()
                            .and_then(|r| r.digests.get(place))
                            .copied()
                            .unwrap_or(0),
                    ),
                    length,
                    out,
                ),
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
    /// `param.records_sent`, `param.ipfix_data_records` and `param.flows_dropped` are updated; `flows_exported` and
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
        // Set when the Template was sent alone, so that the next message has the flow.
        let mut retry = false;
        let mut record = Vec::with_capacity(self.record_len().max(1) * 2);
        // Without flows only the Template is sent (`send_layout_templates()`).
        while j < flows.len() || flows.is_empty() {
            let mut packet = Vec::with_capacity(max_payload);
            export_build_flow_header(&mut packet, self.version, param);
            let mut template_records = 0;
            let mut option_data_records = 0u64;
            if !std::mem::take(&mut retry) && clock.due() {
                let header_len = packet.len();
                let sets = self.template_sets(max_payload.saturating_sub(header_len), param);
                let copies = clock.copies();
                for _ in 0..copies {
                    for (set, count, is_option_data) in &sets {
                        // End the message when the next Set does not fit (RFC 7011 section
                        // 10.3.3).
                        if template_records > 0 && packet.len() + set.len() > max_payload {
                            self.close_message(
                                &mut packet,
                                0,
                                template_records,
                                param,
                                v9_sequence,
                            );
                            messages.push(Message {
                                bytes: std::mem::take(&mut packet),
                                to_every_destination: true,
                                data_records: option_data_records,
                                option_data_records,
                            });
                            if self.version == 10 {
                                param.ipfix_data_records += option_data_records;
                            }
                            export_build_flow_header(&mut packet, self.version, param);
                            template_records = 0;
                            option_data_records = 0;
                        }
                        packet.extend_from_slice(set);
                        if *is_option_data {
                            template_records += 1;
                            option_data_records += 1;
                        } else {
                            template_records += *count;
                        }
                    }
                    if templates_to_every_destination || copies > 1 {
                        self.close_message(&mut packet, 0, template_records, param, v9_sequence);
                        messages.push(Message {
                            bytes: std::mem::take(&mut packet),
                            to_every_destination: true,
                            data_records: option_data_records,
                            option_data_records,
                        });
                        if self.version == 10 {
                            param.ipfix_data_records += option_data_records;
                        }
                        export_build_flow_header(&mut packet, self.version, param);
                        template_records = 0;
                        option_data_records = 0;
                    }
                }
                clock.sent();
            }

            if flows.is_empty() {
                if template_records > 0 {
                    self.close_message(&mut packet, 0, template_records, param, v9_sequence);
                    if self.version == 10 {
                        param.ipfix_data_records += option_data_records;
                    }
                    messages.push(Message {
                        bytes: packet,
                        to_every_destination: true,
                        data_records: option_data_records,
                        option_data_records,
                    });
                }
                break;
            }

            let mut i = 0;
            let mut last_variant: Option<usize> = None;
            let mut set_start = 0;
            let mut records_in_message = 0;
            // The records of the last Set: its header is taken out again when none fits.
            let mut records_in_set = 0;

            while j + i < flows.len() {
                let flow = flows[j + i];
                let variant = self.variant_of(flow);
                let template_id = self.variants[variant]
                    .as_ref()
                    .expect("the Template of a flow exists")
                    .template_id;

                record.clear();
                let count = self.encode_flow(flow, param, &mut record);

                if last_variant.is_none() || Some(variant) != last_variant {
                    if last_variant.is_some() {
                        pad_and_close_set(&mut packet, set_start);
                    }
                    if packet.len() + 4 > max_payload {
                        break;
                    }
                    set_start = packet.len();
                    packet.extend_from_slice(&template_id.to_be_bytes());
                    packet.extend_from_slice(&0u16.to_be_bytes());
                    last_variant = Some(variant);
                    records_in_set = 0;
                }

                if packet.len() + record.len() + 3 > max_payload {
                    break;
                }
                packet.extend_from_slice(&record);
                records_in_message += count;
                records_in_set += count;
                i += 1;
            }
            // A Set Header without records is not sent (RFC 7011 section 3.3).
            if last_variant.is_some() && records_in_set == 0 {
                packet.truncate(set_start);
                last_variant = None;
            }

            if i == 0 {
                // The flow does not fit after the Template: send the Template alone and try
                // again.  A flow that does not fit in an empty message is not exported.
                if template_records == 0 {
                    param.flows_dropped += 1;
                    j += 1;
                } else {
                    retry = true;
                    self.close_message(&mut packet, 0, template_records, param, v9_sequence);
                    if self.version == 10 {
                        param.ipfix_data_records += option_data_records;
                    }
                    messages.push(Message {
                        bytes: packet,
                        to_every_destination: false,
                        data_records: option_data_records,
                        option_data_records,
                    });
                    clock.packet_done();
                }
                continue;
            }

            if last_variant.is_some() {
                pad_and_close_set(&mut packet, set_start);
            }
            self.close_message(
                &mut packet,
                records_in_message,
                template_records,
                param,
                v9_sequence,
            );
            param.records_sent += records_in_message as u64;
            param.ipfix_data_records += records_in_message as u64 + option_data_records;
            messages.push(Message {
                bytes: packet,
                to_every_destination: false,
                data_records: records_in_message as u64 + option_data_records,
                option_data_records,
            });
            clock.packet_done();
            j += i;
            exported += i;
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
            let sequence = (param.ipfix_data_records & 0xffff_ffff) as u32;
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
    /// The number of Data Records, for the Sequence Number of each destination.
    pub data_records: u64,
    /// Those of `data_records` that are Options Data Records and not flow records.
    pub option_data_records: u64,
}

/// When the Template is sent again (the rule is that of `send_ipfix_flows()`).
pub trait TemplateClock {
    /// Whether the next message has the Template.
    fn due(&mut self) -> bool;
    /// The messages in which to put the Template now.
    fn copies(&mut self) -> u32 {
        1
    }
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
    /// The settings of an Exporting Process; `None` for those of the command line.
    settings: Option<TemplateSettings>,
    /// When the periodic PSAMP Reports were sent last (or their intervals started).
    definitions_at: Option<std::time::Instant>,
    statistics_at: Option<std::time::Instant>,
    accuracy_at: Option<std::time::Instant>,
}

/// When an Exporting Process sends its Template again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TemplateSettings {
    /// `templateRefreshPacket`.
    pub refresh_packets: i32,
    /// `templateRefreshTimeout` in seconds; 0 for none.
    pub refresh_seconds: u32,
    /// The messages with the Template before the first data.
    pub initial_count: u32,
    /// Whether the Template is sent while there is no data.
    pub idle: bool,
}

impl LayoutClock {
    pub fn new() -> Self {
        LayoutClock {
            left: 0,
            sent_at: None,
            resend_seen: template_resend_generation(),
            settings: None,
            definitions_at: None,
            statistics_at: None,
            accuracy_at: None,
        }
    }

    /// A clock with its own settings instead of those of the command line.
    pub fn with_settings(settings: TemplateSettings) -> Self {
        LayoutClock {
            settings: Some(settings),
            ..Self::new()
        }
    }

    /// Whether the Template is sent while there is no data.
    pub fn idle(&self) -> bool {
        self.settings
            .map_or_else(ipfix_idle_templates, |settings| settings.idle)
    }
}

impl Default for LayoutClock {
    fn default() -> Self {
        Self::new()
    }
}

impl LayoutClock {
    /// Whether the Template was sent and `--template-refresh-seconds` passed since then.
    pub fn timed_out(&self) -> bool {
        let seconds = self
            .settings
            .map_or_else(template_refresh_seconds, |s| s.refresh_seconds);
        seconds > 0
            && self
                .sent_at
                .is_some_and(|at| at.elapsed().as_secs() >= u64::from(seconds))
    }
}

impl TemplateClock for LayoutClock {
    fn due(&mut self) -> bool {
        self.left <= 0 || self.timed_out() || self.resend_seen != template_resend_generation()
    }
    fn copies(&mut self) -> u32 {
        if self.sent_at.is_none() {
            self.settings
                .map_or_else(template_initial_count, |s| s.initial_count)
        } else {
            1
        }
    }
    fn sent(&mut self) {
        self.left = self
            .settings
            .map_or_else(template_refresh_packets, |s| s.refresh_packets);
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
    let mut sequence = crate::exporter::export_common::netflow9_load_sequence();
    let to_every = target.is_loadbalance && target.destinations.len() > 1;
    let (messages, exported) = encoder.build_packets(
        flows,
        param,
        clock,
        encoder
            .max_payload
            .unwrap_or_else(ipfix_get_max_l4_payload_size),
        to_every,
        &mut sequence,
    );
    crate::exporter::export_common::netflow9_store_sequence(sequence);
    let sent = send_messages(encoder.version, messages, target, param);
    if sent >= 0 {
        param.flows_exported += exported as u64;
        param.packets_sent += sent as u64;
    }
    sent
}

/// Sends the messages.  Returns how many, or -1 when one could not be sent.
fn send_messages(
    version: u16,
    messages: Vec<Message>,
    target: &NetflowTarget,
    param: &mut FlowTrackParameters,
) -> i32 {
    let mut sent = 0;
    for message in messages {
        log::debug!("Sending flow packet len = {}", message.bytes.len());
        let message_records = message.data_records - message.option_data_records;
        let result = if version == 10 {
            let mut bytes = message.bytes;
            target.send_ipfix(
                &mut bytes,
                message.data_records,
                target.is_loadbalance && !message.to_every_destination,
                &mut param.ipfix_destination_records,
            )
        } else if message.to_every_destination {
            target.send_to_every_destination(&message.bytes)
        } else {
            target.send_multi_destinations(&message.bytes)
        };
        match result {
            // RFC 7011 section 10.4: account for the records that a destination did not get.
            Ok(failed) => param.flows_dropped += failed as u64 * message_records,
            Err(_) => return -1,
        }
        sent += 1;
    }
    sent
}

/// Whether an interval of `ms` milliseconds (0: never) has passed since `at`, which is then
/// set to now.  The first call starts the interval.
fn interval_passed(at: &mut Option<std::time::Instant>, ms: u32) -> bool {
    if ms == 0 {
        return false;
    }
    let now = std::time::Instant::now();
    let passed = at.is_some_and(|at| now - at >= std::time::Duration::from_millis(ms.into()));
    if passed || at.is_none() {
        *at = Some(now);
    }
    passed
}

/// Sends the periodic PSAMP Reports when their intervals have passed, and the statistics
/// also with `force`.  `counters` is called only when the statistics are sent.  Returns the
/// number of messages sent, or -1 when one could not be sent.
pub fn send_layout_reports(
    encoder: &LayoutEncoder,
    counters: &dyn Fn() -> Vec<SequenceCounters>,
    force: bool,
    target: &NetflowTarget,
    param: &mut FlowTrackParameters,
    clock: &mut LayoutClock,
) -> i32 {
    let Some(report) = &encoder.report else {
        return 0;
    };
    let definitions = interval_passed(&mut clock.definitions_at, report.options.sequence_ms);
    let statistics = interval_passed(&mut clock.statistics_at, report.options.statistics_ms);
    let accuracy = interval_passed(
        &mut clock.accuracy_at,
        report.options.accuracy_ms.unwrap_or(0),
    );
    let mut sets = Vec::new();
    if definitions {
        sets.extend_from_slice(report.definitions());
    }
    if accuracy {
        sets.extend_from_slice(report.accuracy());
    }
    if statistics || force {
        sets.extend(counters().iter().filter_map(|c| report.statistics_set(c)));
    }
    if sets.is_empty() {
        return 0;
    }
    let max_payload = encoder
        .max_payload
        .unwrap_or_else(ipfix_get_max_l4_payload_size);
    let to_every = target.is_loadbalance && target.destinations.len() > 1;
    // The Templates are sent first when they are due (the sequence number of NetFlow v9 is
    // not used: the Reports are IPFIX).
    let (mut messages, _) = encoder.build_packets(&[], param, clock, max_payload, to_every, &mut 0);
    let mut packet = Vec::new();
    let mut records = 0;
    let mut sets = sets.into_iter().peekable();
    while let Some(set) = sets.next() {
        if records == 0 {
            export_build_flow_header(&mut packet, encoder.version, param);
        }
        packet.extend_from_slice(&set);
        records += 1;
        if sets
            .peek()
            .is_none_or(|next| packet.len() + next.len() > max_payload)
        {
            encoder.close_message(&mut packet, 0, 0, param, &mut 0);
            param.ipfix_data_records += records;
            messages.push(Message {
                bytes: std::mem::take(&mut packet),
                to_every_destination: true,
                data_records: records,
                option_data_records: records,
            });
            clock.packet_done();
            records = 0;
        }
    }
    let sent = send_messages(encoder.version, messages, target, param);
    if sent >= 0 {
        param.packets_sent += sent as u64;
    }
    sent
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
        301 => Source::SelectionSequence,
        312 => Source::FrameSize,
        313..=317 => Source::Section(field.ie.id),
        // The place is given by the caller.
        326 => Source::Digest(0),
        1 => Source::Octets,
        2 => Source::Packets,
        6 => Source::TcpFlags,
        10 => Source::IngressInterface,
        14 => Source::EgressInterface,
        21 => Source::EndSysUpTime,
        22 => Source::StartSysUpTime,
        61 => Source::FlowDirection {
            src_mac: place_of(56),
            dst_mac: place_of(57),
        },
        136 => Source::EndReason,
        150 | 322 => Source::StartSeconds,
        151 => Source::EndSeconds,
        152 | 323 => Source::StartMilliseconds,
        153 => Source::EndMilliseconds,
        154 | 324 => Source::StartMicroseconds,
        155 => Source::EndMicroseconds,
        156 | 325 => Source::StartNanoseconds,
        157 => Source::EndNanoseconds,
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

/// The NTP timestamp of `dateTimeMicroseconds`, with the lower 11 bits of the fraction cleared
/// (RFC 7011 section 6.1.9).  The value is that of the fixed Templates and of C, which convert
/// with `conv_unix_to_ntp()`.
fn microseconds(time: crate::common::TimeVal) -> u128 {
    let ntp = conv_unix_to_ntp(time);
    u128::from((u64::from(ntp.second) << 32) | u64::from(ntp.fraction & !0x7ff))
}

/// The NTP timestamp of `dateTimeNanoseconds`, matching `enc_flowStartNanoSeconds()` in
/// `export.rs`.
fn nanoseconds(time: crate::common::TimeVal) -> u128 {
    let ntp = conv_unix_to_ntp(time);
    u128::from((u64::from(ntp.second) << 32) | u64::from(ntp.fraction))
}

/// `flowDirection` (IE 61), matching `ipfix_flow_direction()` in `export_common.rs`.
fn flow_direction(
    flow: &LayoutFlow,
    forward: usize,
    src_mac: Option<usize>,
    dst_mac: Option<usize>,
    param: &FlowTrackParameters,
) -> u8 {
    if param.direction_mac_set
        && param.track_level >= TrackLevel::FullVlanEther
        && let Some(dir_mac) = param.direction_mac
        && let (Some(src), Some(dst)) = (src_mac, dst_mac)
    {
        let (src, dst) = if forward == 1 { (dst, src) } else { (src, dst) };
        if flow.key[src..src + 6] == dir_mac {
            return IPFIX_FLOWDIRECTION_EGRESS;
        }
        if flow.key[dst..dst + 6] == dir_mac {
            return IPFIX_FLOWDIRECTION_INGRESS;
        }
    }
    forward as u8
}

/// A variable-length Information Element (RFC 7011 section 7).
fn write_variable(value: &[u8], out: &mut Vec<u8>) {
    if value.len() < 255 {
        out.push(value.len() as u8);
    } else {
        out.push(255);
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(value);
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
    let standard = if matches!(value, Value::MplsLabel(_)) {
        3
    } else {
        value.ie_type().standard_length().unwrap_or(0)
    };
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
pub(crate) fn pad_and_close_set(packet: &mut Vec<u8>, set_start: usize) {
    let pad = (4 - (packet.len() - set_start) % 4) % 4;
    packet.resize(packet.len() + pad, 0);
    let length = (packet.len() - set_start) as u16;
    packet[set_start + 2..set_start + 4].copy_from_slice(&length.to_be_bytes());
}
/// Builds the preset [`Layout`] and [`LayoutEncoder`] for `options`.
pub fn preset_encoder(options: &PresetOptions) -> Result<(Layout, LayoutEncoder), String> {
    let layout = preset_layout(options).map_err(|errs| errs.join("; "))?;
    let mut encoder = LayoutEncoder::new(&layout, TemplateIds::SOFTFLOWD, options.version, true)?;
    encoder.record_mode = if options.bi_flag && options.version == 10 {
        RecordMode::Single
    } else {
        RecordMode::Split
    };
    encoder.orientation = Orientation::LowerSide;
    encoder.if_index = options.if_index;
    Ok((layout, encoder))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::layout::compile::{FieldSpec, compile};
    use crate::cache::layout::table::LayoutFlowTable;
    use crate::common::TimeVal;
    use crate::common::TrackLevel;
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
        LayoutEncoder::new(
            &layout(specs),
            TemplateIds::consecutive(512),
            version,
            false,
        )
        .unwrap()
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
        clock: &mut dyn TemplateClock,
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
        assert_eq!(sets.len(), 3);
        assert_eq!(sets[0].0, 2);
        assert_eq!(be16(&sets[0].1, 0), 512);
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
        assert_eq!(sets.len(), 4);
        assert_eq!(sets[0].0, 2);
        assert_eq!(sets[3].0, 512);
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
        assert_eq!(&sets[3].1[..record_len], expected.as_slice());
        assert!(sets[3].1[record_len..].iter().all(|&b| b == 0));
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
        let data_set = sets.iter().find(|s| s.0 == 512).unwrap();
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
        assert_eq!(&data_set.1[..expected.len()], expected.as_slice());

        // With the lower side as the forward direction, as the flows of the options do.
        e.orientation = Orientation::LowerSide;
        let (messages, _) = build(&e, &flows, 1400, &mut clock(16), false);
        let sets = super::tests::sets(&messages[0].bytes, 16);
        let data_set = sets.iter().find(|s| s.0 == 512).unwrap();
        let mut expected = vec![6, 10, 0, 0, 1, 10, 0, 0, 2];
        expected.extend(1234u16.to_be_bytes());
        expected.extend(80u16.to_be_bytes());
        expected.extend(100u64.to_be_bytes());
        expected.extend(100u64.to_be_bytes());
        expected.push(0x12);
        expected.push(0x12);
        assert_eq!(&data_set.1[..expected.len()], expected.as_slice());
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
        let data_set = sets.iter().find(|s| s.0 == 512).unwrap();
        let body = &data_set.1;
        let record_len = e.record_len();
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
        let data_set = sets(&messages[0].bytes, 16)
            .into_iter()
            .find(|s| s.0 == 512)
            .unwrap();
        let body = &data_set.1;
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
                .filter(|(id, _)| *id >= 512)
                .map(|(_, body)| body.len() / e.record_len())
                .sum();
            before += message.data_records as u32;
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
        assert_eq!(sets0.len(), 3);
        assert_eq!(sets0[0].0, 2);
        assert!(!messages[1].to_every_destination);
        let sets1 = sets(&messages[1].bytes, 16);
        assert_eq!(sets1.len(), 1);
        assert_eq!(sets1[0].0, 512);
        // The Template Message has 1 Option Data Record, so the Data Message has the sequence 1.
        assert_eq!(be32(&messages[1].bytes, 8), 1);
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
        // The count is of the Template Record, Option Template Record, Option Data Record and Data Record.
        assert_eq!(be16(m, 2), 4);
        assert_eq!(be32(m, 12), 7);
        assert_eq!(sequence, 8);
        let sets = sets(m, 20);
        assert_eq!(sets[0].0, 0);
        assert_eq!(sets[1].0, 1);
        assert_eq!(sets[2].0, 256);
        assert_eq!(sets[3].0, 512);
        // v9 has no enterprise bit, and the fields are the same.
        assert_eq!(template_fields(&sets[0].1, false).len(), 11);
    }

    #[test]
    fn what_netflow_v9_cannot_export() {
        let large = LayoutEncoder::new(
            &layout(&uni_specs()),
            TemplateIds::consecutive(512),
            9,
            false,
        );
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

    /// A clock that asks for the Template in three messages before the first data.
    struct ThreeCopies;

    impl TemplateClock for ThreeCopies {
        fn due(&mut self) -> bool {
            true
        }
        fn copies(&mut self) -> u32 {
            3
        }
        fn sent(&mut self) {}
        fn packet_done(&mut self) {}
    }

    #[test]
    fn the_options_data_record_is_counted_in_the_message_that_has_it() {
        let e = encoder(&uni_specs(), 10);
        let flows = flows_of(&uni_specs(), &[(tcp(A, B, 0x10, 100, 0), 60)]);
        let (messages, p, _) = build_counted(&e, &flows, 1428, &mut clock(100), false);
        let options = sets(&messages[0].bytes, 16)
            .iter()
            .filter(|(id, _)| (256..512).contains(id))
            .count() as u64;
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].option_data_records, options);
        assert_eq!(messages[0].data_records, 1 + options);
        assert_eq!(p.ipfix_data_records, 1 + options);
    }

    #[test]
    fn copies_of_the_template_are_sent_in_messages_of_their_own() {
        let e = encoder(&uni_specs(), 10);
        let flows = flows_of(&uni_specs(), &[(tcp(A, B, 0x10, 100, 0), 60)]);
        let (messages, _, exported) = build_counted(&e, &flows, 1428, &mut ThreeCopies, false);
        assert_eq!((exported, messages.len()), (1, 4));
        assert!(messages[..3].iter().all(|m| m.to_every_destination));
        assert!(
            messages[1..3]
                .iter()
                .all(|m| m.bytes[16..] == messages[0].bytes[16..])
        );
    }

    #[test]
    fn a_flow_that_does_not_fit_after_the_template_is_sent_in_the_next_message() {
        let e = encoder(&uni_specs(), 10);
        let flows = flows_of(&uni_specs(), &[(tcp(A, B, 0x10, 100, 0), 60)]);
        let mut template = Vec::new();
        e.put_template(&mut template);
        // Room for the header, the Template and less than a Data Record.  The Template is due
        // with every message.
        let size = 16 + template.len() + 4;
        let (messages, p, exported) = build_counted(&e, &flows, size, &mut clock(1), false);
        assert_eq!((exported, p.flows_dropped), (1, 0));
        assert_eq!(messages.len(), 2);
        assert!(messages.iter().all(|m| m.bytes.len() <= size));
    }

    #[test]
    fn a_bidirectional_layout_without_a_reverse_field_makes_a_record_for_each_direction() {
        use crate::cache::layout::compile::TableMode;
        let layout = compile(&uni_specs(), TableMode::Bi).unwrap();
        let e = LayoutEncoder::new(&layout, TemplateIds::consecutive(512), 10, false).unwrap();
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
        let e = LayoutEncoder::new(&layout, TemplateIds::consecutive(512), 10, false).unwrap();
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
        let data_set = sets.iter().find(|s| s.0 == 512).unwrap();
        let record = &data_set.1[..e.record_len()];
        // bi_specs() ends with octets, reverse octets, flags and reverse flags (8 + 8 + 1 + 1).
        let tail = &record[e.record_len() - 18..];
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
            ..Default::default()
        };
        let layout = compile(&specs, settings).unwrap();
        let e = LayoutEncoder::new(&layout, TemplateIds::consecutive(512), 10, false).unwrap();
        // The address family that the table adds to the key is not a field of the record.
        assert_eq!(e.record_len(), 1 + 16 + 16 + 8);
        let mut table = LayoutFlowTable::new(&layout);
        table.process(&tcp(A, B, 0x02, 1, 0), 60, &param());
        let flows: Vec<LayoutFlow> = table.flows.into_values().collect();
        let (messages, p) = build(&e, &flows, 1400, &mut clock(16), false);
        assert_eq!(p.records_sent, 1);
        let mapped: std::net::Ipv6Addr = "::ffff:10.0.0.1".parse().unwrap();
        let bytes = &messages[0].bytes;
        assert!(bytes.windows(16).any(|w| w == mapped.octets()));
    }

    // ----- The split of the export (`splitSharedInformationElements`) -----

    const SPLIT_IDS: TemplateIds = TemplateIds::consecutive(512);

    fn split_specs(address: &str, with_protocol: bool) -> Vec<FieldSpec> {
        let (src, dst) = if address == "6" {
            ("sourceIPv6Address", "destinationIPv6Address")
        } else {
            ("sourceIPv4Address", "destinationIPv4Address")
        };
        let mut specs = vec![
            field("sip", src, true),
            field("dip", dst, true),
            field("sport", "sourceTransportPort", true),
            field("dport", "destinationTransportPort", true),
        ];
        if with_protocol {
            specs.push(field("proto", "protocolIdentifier", true));
        }
        specs.push(field("octets", "octetDeltaCount", false));
        specs.push(field("flags", "tcpControlBits", false));
        specs
    }

    fn split_layout(specs: &[FieldSpec], ipv4_map_ipv6: bool, icmp: bool) -> Layout {
        use crate::cache::layout::compile::{Settings, TableMode};
        let settings = Settings {
            mode: TableMode::Uni,
            ipv4_map_ipv6,
            icmp_type_code_as_destination_transport_port: icmp,
            ..Default::default()
        };
        compile(specs, settings).expect("the Layout is valid")
    }

    /// An IPv4 TCP flow, an IPv4 ICMP flow, an IPv6 TCP flow, and an ICMPv6 flow.
    fn four_kinds_of_packets() -> Vec<ParsedPacket> {
        let v4_tcp = tcp(A, B, 0x10, 1, 0);
        let v4_icmp = ParsedPacket {
            protocol: 1,
            has_icmp: true,
            has_ports: false,
            src_port: 0,
            dst_port: 0x0800,
            ..tcp(A, B, 0, 2, 0)
        };
        let v6 = |packet: ParsedPacket| ParsedPacket {
            af: 10,
            src_ip: "2001:db8::1".parse().unwrap(),
            dst_ip: "2001:db8::2".parse().unwrap(),
            ..packet
        };
        let v6_tcp = v6(tcp(A, B, 0x10, 3, 0));
        let v6_icmp = v6(ParsedPacket {
            protocol: 58,
            dst_port: 0x8000,
            ..v4_icmp.clone()
        });
        vec![v4_tcp, v4_icmp, v6_tcp, v6_icmp]
    }

    fn flows_of_layout(layout: &Layout, packets: &[ParsedPacket]) -> Vec<LayoutFlow> {
        let mut table = LayoutFlowTable::new(layout);
        for packet in packets {
            table.process(packet, 100, &param());
        }
        let mut flows: Vec<LayoutFlow> = table.flows.into_values().collect();
        flows.sort_by_key(|f| f.flow_seq);
        flows
    }

    /// The Templates of the first Template Set: (ID, the Information Element numbers).
    fn templates(message: &[u8]) -> Vec<(u16, Vec<u16>)> {
        let set = sets(message, 16)
            .into_iter()
            .find(|s| s.0 == 2)
            .expect("a Template Set");
        let (body, mut at, mut out) = (set.1, 0, Vec::new());
        while at + 4 <= body.len() {
            let (id, count) = (be16(&body, at), usize::from(be16(&body, at + 2)));
            let ids = (0..count).map(|i| be16(&body, at + 4 + 4 * i)).collect();
            out.push((id, ids));
            at += 4 + 4 * count;
        }
        out
    }

    #[test]
    fn a_split_layout_has_the_four_templates_of_the_exporter_of_the_command_line() {
        let layout = split_layout(&split_specs("6", true), true, true);
        let e = LayoutEncoder::new(&layout, SPLIT_IDS, 10, true).unwrap();
        let flows = flows_of_layout(&layout, &four_kinds_of_packets());
        assert_eq!(flows.len(), 4);
        let refs: Vec<&LayoutFlow> = flows.iter().collect();
        let (messages, _) =
            e.build_packets(&refs, &mut param(), &mut clock(16), 1400, false, &mut 1);
        assert_eq!(
            templates(&messages[0].bytes),
            [
                // 7 and 11 are the ports, 4 the protocol, 1 the octets, and 6 the TCP flags.
                (512, vec![8, 12, 7, 11, 4, 1, 6]),
                (513, vec![8, 12, 32, 4, 1]),
                (514, vec![27, 28, 7, 11, 4, 1, 6]),
                (515, vec![27, 28, 139, 4, 1]),
            ]
        );
    }

    #[test]
    fn the_flows_go_to_the_template_of_their_kind_with_the_values_of_that_template() {
        let layout = split_layout(&split_specs("6", true), true, true);
        let e = LayoutEncoder::new(&layout, SPLIT_IDS, 10, true).unwrap();
        let flows = flows_of_layout(&layout, &four_kinds_of_packets());
        let refs: Vec<&LayoutFlow> = flows.iter().collect();
        let mut p = param();
        let (messages, _) = e.build_packets(&refs, &mut p, &mut clock(16), 1400, false, &mut 1);
        assert_eq!(p.records_sent, 4);
        let mut data = std::collections::BTreeMap::new();
        for message in &messages {
            for (id, body) in sets(&message.bytes, 16) {
                if id >= 512 {
                    data.insert(id, body);
                }
            }
        }
        let ids: Vec<u16> = data.keys().copied().collect();
        assert_eq!(ids, [512, 513, 514, 515]);
        // IPv4: the mapped addresses are the IPv4 addresses of 4 octets, then the two ports.
        assert_eq!(data[&512][..8], [10, 0, 0, 1, 10, 0, 0, 2]);
        assert_eq!(be16(&data[&512], 8), 1234);
        // ICMP: the type and the code (0x0800) are the 2 octets after the addresses, no ports.
        assert_eq!(data[&513][..8], [10, 0, 0, 1, 10, 0, 0, 2]);
        assert_eq!(be16(&data[&513], 8), 0x0800);
        // IPv6: the addresses of 16 octets.
        let v6: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert_eq!(data[&514][..16], v6.octets());
        // ICMPv6.
        assert_eq!(data[&515][..16], v6.octets());
        assert_eq!(be16(&data[&515], 32), 0x8000);
    }

    #[test]
    fn a_layout_that_is_not_split_has_one_template_and_the_values_as_they_are_held() {
        let layout = split_layout(&split_specs("6", true), true, true);
        let e = LayoutEncoder::new(&layout, SPLIT_IDS, 10, false).unwrap();
        let flows = flows_of_layout(&layout, &four_kinds_of_packets());
        let refs: Vec<&LayoutFlow> = flows.iter().collect();
        let mut p = param();
        let (messages, _) = e.build_packets(&refs, &mut p, &mut clock(16), 1400, false, &mut 1);
        assert_eq!(p.records_sent, 4);
        assert_eq!(
            templates(&messages[0].bytes),
            [(512, vec![27, 28, 7, 11, 4, 1, 6])]
        );
        // The IPv4 flows have the mapped addresses (the IANA registry does not define that).
        let data_set = sets(&messages[0].bytes, 16)
            .into_iter()
            .find(|s| s.0 == 512)
            .unwrap();
        let data = &data_set.1;
        let mapped: std::net::Ipv6Addr = "::ffff:10.0.0.1".parse().unwrap();
        assert_eq!(data[..16], mapped.octets());
    }

    #[test]
    fn what_a_layout_cannot_tell_is_not_split() {
        // Without protocolIdentifier as a key, an ICMP flow is not known: the family only.
        let layout = split_layout(&split_specs("6", false), true, true);
        let e = LayoutEncoder::new(&layout, SPLIT_IDS, 10, true).unwrap();
        let flows = flows_of_layout(&layout, &four_kinds_of_packets());
        let refs: Vec<&LayoutFlow> = flows.iter().collect();
        let (messages, _) =
            e.build_packets(&refs, &mut param(), &mut clock(16), 1400, false, &mut 1);
        let ids: Vec<u16> = templates(&messages[0].bytes).iter().map(|t| t.0).collect();
        assert_eq!(ids, [512, 514]);
        // Without ipv4MapIPv6 the Layout of IPv6 has only IPv6 flows: ICMP only.
        let layout = split_layout(&split_specs("6", true), false, true);
        let e = LayoutEncoder::new(&layout, SPLIT_IDS, 10, true).unwrap();
        let flows = flows_of_layout(&layout, &four_kinds_of_packets());
        assert_eq!(flows.len(), 2);
        let refs: Vec<&LayoutFlow> = flows.iter().collect();
        let (messages, _) =
            e.build_packets(&refs, &mut param(), &mut clock(16), 1400, false, &mut 1);
        assert_eq!(
            templates(&messages[0].bytes),
            [
                (514, vec![27, 28, 7, 11, 4, 1, 6]),
                (515, vec![27, 28, 139, 4, 1]),
            ]
        );
        // The Layout of IPv4 has IPv4 flows and ICMP.
        let layout = split_layout(&split_specs("4", true), false, true);
        let e = LayoutEncoder::new(&layout, SPLIT_IDS, 10, true).unwrap();
        let ids: Vec<u16> = {
            let mut packet = Vec::new();
            e.put_template(&mut packet);
            templates_of_set(&packet)
        };
        assert_eq!(ids, [512, 513]);
        // Nothing to split: one Template, and the first ID.
        let layout = split_layout(&split_specs("4", true), false, false);
        let e = LayoutEncoder::new(&layout, SPLIT_IDS, 10, false).unwrap();
        let mut packet = Vec::new();
        assert_eq!(e.put_template(&mut packet), 3);
        assert_eq!(templates_of_set(&packet), [512]);
    }

    /// The Template IDs of a Template Set that starts at the beginning of `set`.
    fn templates_of_set(set: &[u8]) -> Vec<u16> {
        let mut out = Vec::new();
        for (id, body) in sets(set, 0) {
            if id == 2 || id == 0 {
                let mut at = 0;
                while at + 4 <= body.len() {
                    let count = usize::from(be16(&body, at + 2));
                    if count == 0 {
                        break;
                    }
                    out.push(be16(&body, at));
                    at += 4 + 4 * count;
                }
            }
        }
        out
    }

    #[test]
    fn netflow_v9_has_icmp_type_code_ipv6_and_flow_end_reason_and_no_other_element_above_127() {
        let layout = split_layout(&split_specs("6", true), true, true);
        // The ICMPv6 Template has the element 139 and flowEndReason (136), as the exporter of the command line has.
        assert!(LayoutEncoder::new(&layout, SPLIT_IDS, 9, true).is_ok());
        // flowStartMilliseconds (152) is above 127 and is not allowed.
        let mut specs = split_specs("6", true);
        specs.push(field("start", "flowStartMilliseconds", false));
        let layout = split_layout(&specs, true, true);
        let error = LayoutEncoder::new(&layout, SPLIT_IDS, 9, true).unwrap_err();
        assert!(error.contains("flowStartMilliseconds"), "{error}");
    }

    #[test]
    fn the_ids_of_the_exporter_of_the_command_line_are_kept_for_the_preset() {
        assert_eq!(TemplateIds::SOFTFLOWD.ids, [1024, 1025, 2048, 2049]);
        assert_eq!(TemplateIds::consecutive(512).ids, [512, 513, 514, 515]);
    }

    #[test]
    fn microseconds_timestamps_follow_rfc7011_section_6_1_9() {
        let t = TimeVal {
            tv_sec: 1_700_000_000,
            tv_usec: 500_001,
        };
        let encoded = microseconds(t) as u64;
        let second = (encoded >> 32) as u32;
        let fraction = (encoded & 0xffff_ffff) as u32;
        assert_eq!(second, 1_700_000_000u32.wrapping_add(0x83AA_7E80));
        // Lower 11 bits of the fraction MUST be zero (RFC 7011 section 6.1.9).
        assert_eq!(fraction & 0x7ff, 0);
        // 0.500001 s is just above 2^31.  As C, (usec + 1) is converted, so that a collector
        // that cuts the fraction reads the same microsecond.
        assert_eq!((u64::from(fraction) * 1_000_000) >> 32, 500_001);
        assert!((0x8000_0000..0x8001_0000).contains(&fraction));
    }

    #[test]
    fn mpls_label_stack_section_and_post_vlan_id_are_encoded() {
        let specs = [
            field("m0", "mplsTopLabelStackSection", true),
            field("pv", "postVlanId", false),
            field("m1", "mplsLabelStackSection2", false),
        ];
        let layout = compile(&specs, crate::cache::layout::compile::TableMode::Uni).unwrap();
        let e = LayoutEncoder::new(&layout, SPLIT_IDS, 10, false).unwrap();
        let mut table = LayoutFlowTable::new(&layout);
        let p = ParsedPacket {
            af: 2,
            protocol: 6,
            vlan_id: 200,
            mpls_labels: vec![0x1234_5678, 0x9abc_def0],
            length: 64,
            ..Default::default()
        };
        table.process(&p, 64, &param());
        let flow = table.flows.values().next().unwrap();
        let mut out = Vec::new();
        e.encode_record(flow, 0, &param(), &mut out);
        assert_eq!(out, [0x12, 0x34, 0x56, 0x00, 0x00, 0x9a, 0xbc, 0xde]);
    }

    #[test]
    fn interface_and_flow_direction_are_encoded() {
        let specs = [
            field("sm", "sourceMacAddress", true),
            field("dm", "postDestinationMacAddress", true),
            field("in", "ingressInterface", false),
            field("out", "egressInterface", false),
            field("dir", "flowDirection", false),
        ];
        let layout = compile(&specs, crate::cache::layout::compile::TableMode::Bi).unwrap();
        let mut e = LayoutEncoder::new(&layout, SPLIT_IDS, 10, false).unwrap();
        e.if_index = 42;
        let mut table = LayoutFlowTable::new(&layout);
        let p = ParsedPacket {
            af: 2,
            protocol: 6,
            src_mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
            dst_mac: [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb],
            length: 64,
            ..Default::default()
        };
        table.process(&p, 64, &param());
        let flow = table.flows.values().next().unwrap();

        let mut p_egress = param();
        p_egress.track_level = TrackLevel::FullVlanEther;
        p_egress.direction_mac_set = true;
        p_egress.direction_mac = Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        let mut out = Vec::new();
        e.encode_record(flow, 0, &p_egress, &mut out);
        assert_eq!(
            &out[12..],
            [0, 0, 0, 42, 0, 0, 0, 42, IPFIX_FLOWDIRECTION_EGRESS]
        );

        // Reversing forward swaps the MAC pair, so the same flow is ingress.
        out.clear();
        e.encode_record(flow, 1, &p_egress, &mut out);
        assert_eq!(
            &out[12..],
            [0, 0, 0, 42, 0, 0, 0, 42, IPFIX_FLOWDIRECTION_INGRESS]
        );

        // Without direction_mac, flowDirection falls back to the forward side index.
        out.clear();
        e.encode_record(flow, 0, &param(), &mut out);
        assert_eq!(out[20], 0);
        out.clear();
        e.encode_record(flow, 1, &param(), &mut out);
        assert_eq!(out[20], 1);
    }

    #[test]
    fn preset_compiles_for_all_time_formats_and_versions() {
        for version in [9u16, 10u16] {
            for time_format in [0u8, b's', b'm', b'M', b'n'] {
                for bi_flag in [false, true] {
                    let opts = PresetOptions {
                        version,
                        time_format,
                        bi_flag,
                        ..PresetOptions::default()
                    };
                    let (_layout, encoder) = preset_encoder(&opts).expect("preset should build");
                    assert_eq!(encoder.version, version);
                    assert_eq!(encoder.option_template_id, 256);
                }
            }
        }
    }

    #[test]
    fn preset_compiles_for_track_levels_and_mpls() {
        for track_level in [
            TrackLevel::Full,
            TrackLevel::FullVlan,
            TrackLevel::FullVlanEther,
        ] {
            for max_num_label in [0u8, 3u8, 10u8] {
                let opts = PresetOptions {
                    track_level,
                    max_num_label,
                    bi_flag: true,
                    version: 10,
                    ..PresetOptions::default()
                };
                let (layout, encoder) = preset_encoder(&opts).expect("preset should build");
                assert!(layout.zero_missing_keys);
                assert!(layout.ipv4_map_ipv6);
                assert!(layout.icmp_type_code_as_destination_transport_port);
                assert_eq!(encoder.record_mode, RecordMode::Single);
                assert_eq!(encoder.orientation, Orientation::LowerSide);
            }
        }
    }

    #[test]
    fn a_message_of_templates_alone_has_no_empty_data_set() {
        use crate::cache::layout::compile::TableMode;
        use crate::expire::ExpireMode;

        let field = |name: &str, ie: &str| FieldSpec {
            name: name.to_string(),
            ie_name: Some(ie.to_string()),
            ..Default::default()
        };
        let layout = compile(
            &[
                field("s", "sourceIPv4Address"),
                field("o", "octetDeltaCount"),
            ],
            TableMode::Uni,
        )
        .unwrap();
        let encoder = LayoutEncoder::new(&layout, TemplateIds::consecutive(256), 10, true).unwrap();
        let mut table = LayoutFlowTable::new(&layout);
        let mut param = FlowTrackParameters {
            max_flows: 10,
            ..Default::default()
        };
        table.process(&ParsedPacket::default(), 100, &param);
        let flows = table.scan(ExpireMode::All, 0, &param);
        let refs: Vec<&LayoutFlow> = flows.iter().collect();
        // Room for some of the Template Sets and not for the record after them.
        for max_payload in 100..400 {
            let mut clock = LayoutClock::new();
            let (messages, _) =
                encoder.build_packets(&refs, &mut param, &mut clock, max_payload, false, &mut 1);
            for message in &messages {
                let mut at = 16;
                while at + 4 <= message.bytes.len() {
                    let length = usize::from(be16(&message.bytes, at + 2));
                    assert!(length > 4, "{max_payload}: {:02x?}", message.bytes);
                    at += length;
                }
                assert_eq!(at, message.bytes.len(), "{max_payload}");
            }
        }
    }
}
