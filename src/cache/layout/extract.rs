// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The values of the Information Elements that a packet gives.
//!
//! `extract()` returns `None` when the packet has no value for the element, for example the
//! IPv4 source address of an IPv6 packet.  What that means depends on the field: a packet
//! without the value of a flow key is not measured in the Cache, and a non-key field without a
//! value stays as it is.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::ie::IeType;
use crate::packet_parser::ParsedPacket;

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const IPPROTO_ICMP: u8 = 1;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;

/// Every Information Element that `extract()` can give a value for.
pub const PACKET_IES: [u16; 39] = [
    4, 5, 6, 7, 8, 11, 12, 27, 28, 31, 32, 54, 56, 57, 58, 59, 60, 70, 71, 72, 73, 74, 75, 76, 77,
    78, 79, 139, 176, 177, 178, 179, 180, 181, 182, 183, 193, 195, 196,
];

/// The value of an Information Element, in the standard length of its type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Value {
    U8(u8),
    U16(u16),
    U32(u32),
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    Mac([u8; 6]),
    /// An MPLS label stack entry without the TTL (Label, Exp and S: 3 octets).
    MplsLabel([u8; 3]),
}

impl Value {
    /// The data type whose standard encoding is this value.
    pub fn ie_type(&self) -> IeType {
        match self {
            Value::U8(_) => IeType::Unsigned8,
            Value::U16(_) => IeType::Unsigned16,
            Value::U32(_) => IeType::Unsigned32,
            Value::Ipv4(_) => IeType::Ipv4Address,
            Value::Ipv6(_) => IeType::Ipv6Address,
            Value::Mac(_) => IeType::MacAddress,
            Value::MplsLabel(_) => IeType::OctetArray,
        }
    }

    /// Appends the standard encoding (network byte order) to `out`.
    pub fn write(&self, out: &mut Vec<u8>) {
        match self {
            Value::U8(v) => out.push(*v),
            Value::U16(v) => out.extend_from_slice(&v.to_be_bytes()),
            Value::U32(v) => out.extend_from_slice(&v.to_be_bytes()),
            Value::Ipv4(v) => out.extend_from_slice(&v.octets()),
            Value::Ipv6(v) => out.extend_from_slice(&v.octets()),
            Value::Mac(v) => out.extend_from_slice(v),
            Value::MplsLabel(v) => out.extend_from_slice(v),
        }
    }
}

/// What a Layout changes in the values (the leaves of `cacheLayout` in `rsoftflowd.yang`).  The
/// default is the strict one, as the IANA registry defines the Information Elements.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExtractOptions {
    /// `ipv4MapIPv6`: an IPv4 packet has the IPv6 address Information Elements (27 and 28), with
    /// the IPv4-mapped address (`::ffff:a.b.c.d`).  The IANA registry defines these elements as
    /// the addresses in the IPv6 header, so this is not defined by the IPFIX information model.
    pub ipv4_map_ipv6: bool,
    /// `icmpTypeCodeAsDestinationTransportPort`: an ICMP or ICMPv6 packet has
    /// `destinationTransportPort` (11) with the value `type * 256 + code`, and
    /// `sourceTransportPort` (7) with the value 0 (as softflowd's `packet.c` does).  The IANA
    /// registry defines `destinationTransportPort` as the port of the transport protocol header
    /// and gives ICMP `icmpTypeCodeIPv4` and `icmpTypeCodeIPv6`, so this is not defined by the
    /// IPFIX information model.
    pub icmp_type_code_as_destination_transport_port: bool,
}

/// The value of the Information Element `id` in `packet`, as the registry defines it.
///
/// Original: none (`extract_with()` with the default options).
pub fn extract(id: u16, packet: &ParsedPacket) -> Option<Value> {
    extract_with(id, packet, ExtractOptions::default())
}

/// The value of the Information Element `id` in `packet`.
///
/// - The ports of 7 and 11 are those of a TCP, UDP, DCCP or SCTP header; 180 and 181 are those
///   of UDP, and 182 and 183 those of TCP.  With
///   `options.icmp_type_code_as_destination_transport_port`, an ICMP or ICMPv6 packet whose header
///   was read also has 11 as `type * 256 + code` and 7 as 0.  A packet without the header (a
///   fragment that is not the first, a cut header, another protocol) has none.
/// - The type and the code of ICMP (32, 139, 176 to 179) are those of the ICMP or ICMPv6 header
///   that was read.
/// - 27 and 28 are the addresses of an IPv6 packet, and with `options.ipv4_map_ipv6` those of an
///   IPv4 packet as IPv4-mapped addresses.
/// - 54 is the Identification of the IPv4 header or of the IPv6 Fragment header, and 0 for an
///   IPv6 packet without one, as `ParsedPacket::frag_id` says.
/// - The MAC addresses (56, 57) are those of the frame; they are 0 when the link layer is not
///   Ethernet, as `ParsedPacket` does not tell the two cases apart.
/// - 58 is the VLAN id of the innermost tag, 0 for an untagged frame, as the flows of the
///   command line have it.
/// - 6 is the TCP flags of the packet; the OR over the packets of a flow is made by the Cache.
pub fn extract_with(id: u16, packet: &ParsedPacket, options: ExtractOptions) -> Option<Value> {
    let p = packet;
    let v4 = p.af == AF_INET;
    let v6 = p.af == AF_INET6;
    let tcp = p.has_ports && p.protocol == IPPROTO_TCP;
    let udp = p.has_ports && p.protocol == IPPROTO_UDP;
    let icmp4 = p.has_icmp && v4 && p.protocol == IPPROTO_ICMP;
    let icmp6 = p.has_icmp && v6 && p.protocol == IPPROTO_ICMPV6;
    let icmp_as_port = options.icmp_type_code_as_destination_transport_port && (icmp4 || icmp6);
    // The type and the code of ICMP are in dst_port (see ParsedPacket::has_icmp).
    let icmp_type = (p.dst_port >> 8) as u8;
    let icmp_code = (p.dst_port & 0xff) as u8;
    let address = |ip: IpAddr, want_v4: bool| match (ip, want_v4) {
        (IpAddr::V4(a), true) => Some(Value::Ipv4(a)),
        (IpAddr::V6(a), false) => Some(Value::Ipv6(a)),
        _ => None,
    };
    // The IPv6 address Information Elements: an IPv4 packet has the mapped address with
    // `ipv4MapIPv6`.
    let address6 = |ip: IpAddr| match ip {
        IpAddr::V6(a) => Some(Value::Ipv6(a)),
        IpAddr::V4(a) if options.ipv4_map_ipv6 => Some(Value::Ipv6(a.to_ipv6_mapped())),
        IpAddr::V4(_) => None,
    };
    match id {
        4 => Some(Value::U8(p.protocol)),
        5 => Some(Value::U8(p.tos)),
        6 => tcp.then_some(Value::U16(u16::from(p.tcp_flags))),
        7 => p
            .has_ports
            .then_some(Value::U16(p.src_port))
            .or_else(|| icmp_as_port.then_some(Value::U16(0))),
        11 => (p.has_ports || icmp_as_port).then_some(Value::U16(p.dst_port)),
        8 => v4.then(|| address(p.src_ip, true)).flatten(),
        12 => v4.then(|| address(p.dst_ip, true)).flatten(),
        27 => (v4 || v6).then(|| address6(p.src_ip)).flatten(),
        28 => (v4 || v6).then(|| address6(p.dst_ip)).flatten(),
        31 => v6.then_some(Value::U32(p.ip6_flowlabel)),
        32 => icmp4.then_some(Value::U16(p.dst_port)),
        139 => icmp6.then_some(Value::U16(p.dst_port)),
        54 => (v4 || v6).then_some(Value::U32(p.frag_id)),
        56 => Some(Value::Mac(p.src_mac)),
        57 => Some(Value::Mac(p.dst_mac)),
        58 => Some(Value::U16(p.vlan_id)),
        // As C: postVlanId is the VLAN id of the other end of the packet, which a frame
        // does not have.
        59 => Some(Value::U16(0)),
        60 => v4.then_some(Value::U8(4)).or(v6.then_some(Value::U8(6))),
        70..=79 => p.mpls_labels.get(usize::from(id - 70)).map(|label| {
            let bytes = label.to_be_bytes();
            Value::MplsLabel([bytes[0], bytes[1], bytes[2]])
        }),
        176 => icmp4.then_some(Value::U8(icmp_type)),
        177 => icmp4.then_some(Value::U8(icmp_code)),
        178 => icmp6.then_some(Value::U8(icmp_type)),
        179 => icmp6.then_some(Value::U8(icmp_code)),
        180 => udp.then_some(Value::U16(p.src_port)),
        181 => udp.then_some(Value::U16(p.dst_port)),
        182 => tcp.then_some(Value::U16(p.src_port)),
        183 => tcp.then_some(Value::U16(p.dst_port)),
        193 => v6.then_some(Value::U8(p.ip6_next_header)),
        195 => Some(Value::U8(p.tos >> 2)),
        196 => Some(Value::U8(p.tos >> 5)),
        _ => None,
    }
}

/// A zero value of the standard type of Information Element `id`.
pub fn zero_value(id: u16) -> Value {
    if let Some(entry) = crate::ie::by_id(id) {
        match entry.ty {
            crate::ie::IeType::Unsigned8 => Value::U8(0),
            crate::ie::IeType::Unsigned16 => Value::U16(0),
            crate::ie::IeType::Unsigned32 => Value::U32(0),
            crate::ie::IeType::Ipv4Address => Value::Ipv4(std::net::Ipv4Addr::UNSPECIFIED),
            crate::ie::IeType::Ipv6Address => Value::Ipv6(std::net::Ipv6Addr::UNSPECIFIED),
            crate::ie::IeType::MacAddress => Value::Mac([0; 6]),
            crate::ie::IeType::OctetArray => Value::MplsLabel([0; 3]),
            _ => Value::U8(0),
        }
    } else {
        Value::U8(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::layout::pairs::PAIRS;
    use crate::ie;

    fn ipv4_tcp() -> ParsedPacket {
        ParsedPacket {
            af: AF_INET,
            protocol: IPPROTO_TCP,
            src_ip: "10.0.0.1".parse().unwrap(),
            dst_ip: "10.0.0.2".parse().unwrap(),
            src_port: 1234,
            dst_port: 80,
            has_ports: true,
            vlan_id: 100,
            src_mac: [2, 0, 0, 0, 0, 1],
            dst_mac: [2, 0, 0, 0, 0, 2],
            tcp_flags: 0x12,
            tos: 0xb8,
            frag_id: 7,
            ..Default::default()
        }
    }

    fn ipv6_udp() -> ParsedPacket {
        ParsedPacket {
            af: AF_INET6,
            protocol: IPPROTO_UDP,
            src_ip: "2001:db8::1".parse().unwrap(),
            dst_ip: "2001:db8::2".parse().unwrap(),
            src_port: 5000,
            dst_port: 53,
            has_ports: true,
            ip6_flowlabel: 0xabcde,
            ip6_next_header: 17,
            ..Default::default()
        }
    }

    fn icmp(af: u16, protocol: u8, type_and_code: u16) -> ParsedPacket {
        ParsedPacket {
            af,
            protocol,
            has_icmp: true,
            dst_port: type_and_code,
            ..Default::default()
        }
    }

    #[test]
    fn an_ipv4_tcp_packet() {
        let p = ipv4_tcp();
        let value = |id| extract(id, &p);
        assert_eq!(value(4), Some(Value::U8(6)));
        assert_eq!(value(5), Some(Value::U8(0xb8)));
        assert_eq!(value(6), Some(Value::U16(0x12)));
        assert_eq!(value(8), Some(Value::Ipv4("10.0.0.1".parse().unwrap())));
        assert_eq!(value(12), Some(Value::Ipv4("10.0.0.2".parse().unwrap())));
        assert_eq!(value(7), Some(Value::U16(1234)));
        assert_eq!(value(11), Some(Value::U16(80)));
        assert_eq!(value(182), Some(Value::U16(1234)));
        assert_eq!(value(183), Some(Value::U16(80)));
        assert_eq!(value(54), Some(Value::U32(7)));
        assert_eq!(value(56), Some(Value::Mac([2, 0, 0, 0, 0, 1])));
        assert_eq!(value(57), Some(Value::Mac([2, 0, 0, 0, 0, 2])));
        assert_eq!(value(58), Some(Value::U16(100)));
        assert_eq!(value(60), Some(Value::U8(4)));
        assert_eq!(value(195), Some(Value::U8(0xb8 >> 2)));
        assert_eq!(value(196), Some(Value::U8(0xb8 >> 5)));
        // What an IPv4 TCP packet does not have.
        for id in [27, 28, 31, 32, 139, 176, 177, 178, 179, 180, 181, 193] {
            assert_eq!(value(id), None, "{id}");
        }
    }

    #[test]
    fn an_ipv6_udp_packet() {
        let p = ipv6_udp();
        let value = |id| extract(id, &p);
        assert_eq!(value(27), Some(Value::Ipv6("2001:db8::1".parse().unwrap())));
        assert_eq!(value(28), Some(Value::Ipv6("2001:db8::2".parse().unwrap())));
        assert_eq!(value(180), Some(Value::U16(5000)));
        assert_eq!(value(181), Some(Value::U16(53)));
        assert_eq!(value(31), Some(Value::U32(0xabcde)));
        assert_eq!(value(193), Some(Value::U8(17)));
        assert_eq!(value(54), Some(Value::U32(0)));
        assert_eq!(value(60), Some(Value::U8(6)));
        for id in [6, 8, 12, 32, 139, 182, 183] {
            assert_eq!(value(id), None, "{id}");
        }
    }

    #[test]
    fn icmp_packets() {
        // An echo request: type 8, code 0.
        let p = icmp(AF_INET, IPPROTO_ICMP, 0x0800);
        assert_eq!(extract(32, &p), Some(Value::U16(0x0800)));
        assert_eq!(extract(176, &p), Some(Value::U8(8)));
        assert_eq!(extract(177, &p), Some(Value::U8(0)));
        assert_eq!(extract(139, &p), None);
        assert_eq!(extract(178, &p), None);
        assert_eq!(extract(7, &p), None);
        // A neighbor solicitation of ICMPv6: type 135, code 0.
        let p = icmp(AF_INET6, IPPROTO_ICMPV6, 0x8700);
        assert_eq!(extract(139, &p), Some(Value::U16(0x8700)));
        assert_eq!(extract(178, &p), Some(Value::U8(135)));
        assert_eq!(extract(179, &p), Some(Value::U8(0)));
        assert_eq!(extract(32, &p), None);
        // An ICMP header that was not read.
        let p = ParsedPacket {
            has_icmp: false,
            ..icmp(AF_INET, IPPROTO_ICMP, 0)
        };
        assert_eq!(extract(32, &p), None);
        assert_eq!(extract(176, &p), None);
    }

    #[test]
    fn a_packet_without_ports() {
        let p = ParsedPacket {
            af: AF_INET,
            protocol: 47,
            ..Default::default()
        };
        for id in [6, 7, 11, 180, 181, 182, 183] {
            assert_eq!(extract(id, &p), None, "{id}");
        }
        assert_eq!(extract(4, &p), Some(Value::U8(47)));
    }

    #[test]
    fn the_elements_of_a_pair_are_the_two_ends_of_the_packet() {
        let p = ipv4_tcp();
        let q = ParsedPacket {
            src_ip: p.dst_ip,
            dst_ip: p.src_ip,
            src_port: p.dst_port,
            dst_port: p.src_port,
            src_mac: p.dst_mac,
            dst_mac: p.src_mac,
            ..ipv4_tcp()
        };
        for pair in &PAIRS {
            assert_eq!(
                extract(pair.source, &p),
                extract(pair.destination, &q),
                "{}",
                pair.source
            );
            assert_eq!(
                extract(pair.destination, &p),
                extract(pair.source, &q),
                "{}",
                pair.destination
            );
        }
    }

    #[test]
    fn the_values_have_the_type_of_the_table_and_the_standard_length() {
        let mut mpls = ipv4_tcp();
        mpls.mpls_labels = (0u32..10).map(|i| 0x0010_0000 + (i << 12) + i).collect();
        let packets = [
            mpls,
            ipv6_udp(),
            icmp(AF_INET, IPPROTO_ICMP, 0x0800),
            icmp(AF_INET6, IPPROTO_ICMPV6, 0x8000),
        ];
        let mut seen = std::collections::BTreeSet::new();
        for id in PACKET_IES {
            let entry = ie::by_id(id).unwrap_or_else(|| panic!("{id} is not in the table"));
            for packet in &packets {
                if let Some(value) = extract(id, packet) {
                    seen.insert(id);
                    assert_eq!(value.ie_type(), entry.ty, "{}", entry.name);
                    let mut bytes = Vec::new();
                    value.write(&mut bytes);
                    let expected = if (70..=79).contains(&id) {
                        Some(3)
                    } else {
                        entry.ty.standard_length()
                    };
                    assert_eq!(Some(bytes.len() as u16), expected, "{}", entry.name);
                }
            }
        }
        // Every element is given a value by one of the packets above.
        assert_eq!(seen.len(), PACKET_IES.len());
        assert_eq!(extract(1, &ipv4_tcp()), None);
        assert_eq!(extract(65535, &ipv4_tcp()), None);
    }

    #[test]
    fn post_vlan_id_and_mpls_label_stack_sections() {
        let mut p = ipv4_tcp();
        p.mpls_labels = vec![0x1234_5678, 0x9abc_def0];
        assert_eq!(extract(59, &p), Some(Value::U16(0)));
        assert_eq!(extract(70, &p), Some(Value::MplsLabel([0x12, 0x34, 0x56])));
        assert_eq!(extract(71, &p), Some(Value::MplsLabel([0x9a, 0xbc, 0xde])));
        assert_eq!(extract(72, &p), None);
        assert_eq!(extract(79, &p), None);
    }

    #[test]
    fn a_value_is_written_in_network_byte_order() {
        let mut out = Vec::new();
        Value::U16(0x0102).write(&mut out);
        Value::U32(0x0304_0506).write(&mut out);
        Value::Ipv4(Ipv4Addr::new(10, 0, 0, 1)).write(&mut out);
        Value::Mac([1, 2, 3, 4, 5, 6]).write(&mut out);
        assert_eq!(out, [1, 2, 3, 4, 5, 6, 10, 0, 0, 1, 1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn an_ipv4_packet_has_the_mapped_ipv6_addresses_only_with_ipv4_map_ipv6() {
        let p = ipv4_tcp();
        let on = ExtractOptions {
            ipv4_map_ipv6: true,
            ..Default::default()
        };
        assert_eq!(extract(27, &p), None);
        assert_eq!(extract(28, &p), None);
        let mapped = |text: &str| Some(Value::Ipv6(text.parse().unwrap()));
        assert_eq!(extract_with(27, &p, on), mapped("::ffff:10.0.0.1"));
        assert_eq!(extract_with(28, &p, on), mapped("::ffff:10.0.0.2"));
        // Nothing else changes: the IPv4 elements of an IPv4 packet, and the IPv6 packets.
        assert_eq!(extract_with(8, &p, on), extract(8, &p));
        let q = ipv6_udp();
        assert_eq!(extract_with(27, &q, on), extract(27, &q));
        assert_eq!(extract_with(8, &q, on), None);
    }

    #[test]
    fn an_icmp_packet_has_the_type_and_code_as_the_destination_port_only_with_the_option() {
        let on = ExtractOptions {
            icmp_type_code_as_destination_transport_port: true,
            ..Default::default()
        };
        // ICMPv4 echo request: type 8, code 0.
        let p4 = icmp(AF_INET, IPPROTO_ICMP, 0x0800);
        assert_eq!(extract(7, &p4), None);
        assert_eq!(extract(11, &p4), None);
        assert_eq!(extract_with(7, &p4, on), Some(Value::U16(0)));
        assert_eq!(extract_with(11, &p4, on), Some(Value::U16(0x0800)));
        // ICMPv6 neighbor solicitation: type 135, code 0.
        let p6 = icmp(AF_INET6, IPPROTO_ICMPV6, 0x8700);
        assert_eq!(extract(7, &p6), None);
        assert_eq!(extract(11, &p6), None);
        assert_eq!(extract_with(7, &p6, on), Some(Value::U16(0)));
        assert_eq!(extract_with(11, &p6, on), Some(Value::U16(0x8700)));
        // An ICMP header that was not read has no port value even with the option.
        let unread = ParsedPacket {
            has_icmp: false,
            ..icmp(AF_INET, IPPROTO_ICMP, 0x0800)
        };
        assert_eq!(extract_with(7, &unread, on), None);
        assert_eq!(extract_with(11, &unread, on), None);
        // TCP and UDP ports are unchanged.
        let tcp = ipv4_tcp();
        assert_eq!(extract_with(7, &tcp, on), Some(Value::U16(1234)));
        assert_eq!(extract_with(11, &tcp, on), Some(Value::U16(80)));
    }
}
