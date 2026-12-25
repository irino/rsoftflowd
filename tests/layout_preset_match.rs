// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! Tests that the export output of the cache layout matches the legacy export path for presets.

use byteorder::{BigEndian, ByteOrder};
use rsoftflowd::cache::layout::compile::{Settings, TableMode, compile};
use rsoftflowd::cache::layout::export::{LayoutEncoder, Orientation, RecordMode, TemplateIds};
use rsoftflowd::cache::layout::table::LayoutFlowTable;
use rsoftflowd::common::{Flow, FlowKey, FlowTrackParameters, TimeVal};
use rsoftflowd::exporter::{Destination, ExportSocket, NetflowTarget, SendParameter, send_flows};
use rsoftflowd::packet_parser::parse_packet;
use std::net::UdpSocket;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

fn ipfix_flow_records(message: &[u8]) -> Vec<Vec<u8>> {
    let mut records = Vec::new();
    let mut off = 16;
    while off + 4 <= message.len() {
        let id = BigEndian::read_u16(&message[off..]);
        let len = usize::from(BigEndian::read_u16(&message[off + 2..]));
        if id >= 512 {
            records.push(message[off + 4..off + len].to_vec());
        }
        off += len;
    }
    records
}

#[test]
fn preset_layout_records_byte_match_legacy() {
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.connect(receiver.local_addr().unwrap()).unwrap();
    let target = NetflowTarget {
        destinations: vec![Destination {
            socket: ExportSocket::Udp(sender),
            arg: receiver.local_addr().unwrap().to_string(),
        }],
        version: 10,
        is_loadbalance: false,
    };

    let key = FlowKey {
        af: libc::AF_INET as u16,
        protocol: 6,
        addr: [
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 200)),
        ],
        port: [12345, 80],
        vlanid: [0, 0],
        ethermac: [[0; 6]; 2],
        mpls_label_depth: 0,
        mpls_labels: [0; 10],
    };

    let flow = Flow {
        flow_seq: 1,
        flow_start: TimeVal {
            tv_sec: 1600000000,
            tv_usec: 0,
        },
        flow_last: TimeVal {
            tv_sec: 1600000005,
            tv_usec: 0,
        },
        octets: [100, 100],
        packets: [1, 1],
        tcp_flags: [0x02, 0x10],
        tos: [0, 0],
        ip6_flowlabel: [0, 0],
        src_mac: [0; 6],
        dst_mac: [0; 6],
        flow_end_reason: rsoftflowd::common::FLOW_END_REASON_IDLE_TIMEOUT,
        key: Arc::new(key),
        expiry_key: None,
        expiry_reason: rsoftflowd::common::ExpiryReason::General,
    };

    let mut param = FlowTrackParameters::default();
    rsoftflowd::exporter::export_common::set_pkts_until_template(0);

    let sent = send_flows(SendParameter {
        flows: &[&flow],
        target: &target,
        ifidx: 0,
        param: &mut param,
        verbose: false,
    });
    assert_eq!(sent, 1);

    let mut legacy_buf = [0; 2048];
    let legacy_len = receiver.recv(&mut legacy_buf).unwrap();
    let legacy_packet = legacy_buf[..legacy_len].to_vec();
    let legacy_data = ipfix_flow_records(&legacy_packet);

    let mut p = vec![0u8; 14];
    p[12] = 0x08;
    p[13] = 0x00;
    let ip = vec![
        0x45, 0, 0, 44, 0, 0, 0, 0, 64, 6, 0, 0, 192, 168, 1, 100, 192, 168, 1, 200,
    ];
    p.extend_from_slice(&ip);
    let tcp = vec![
        0x30, 0x39, 0x00, 0x50, 0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x02, // SYN
        0x10, 0x00, 0, 0, 0, 0,
    ];
    p.extend_from_slice(&tcp);

    let parsed = parse_packet(
        rsoftflowd::packet_parser::DLT_EN10MB,
        &p,
        p.len() as u32,
        p.len() as u32,
        rsoftflowd::common::TrackLevel::Full,
        true,
        TimeVal {
            tv_sec: 1600000000,
            tv_usec: 0,
        },
    )
    .unwrap();

    let mut p_rev = vec![0u8; 14];
    p_rev[12] = 0x08;
    p_rev[13] = 0x00;
    let ip_rev = vec![
        0x45, 0, 0, 44, 0, 0, 0, 0, 64, 6, 0, 0, 192, 168, 1, 200, 192, 168, 1, 100,
    ];
    p_rev.extend_from_slice(&ip_rev);
    let tcp_rev = vec![
        0x00, 0x50, 0x30, 0x39, 0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x10, // ACK
        0x10, 0x00, 0, 0, 0, 0,
    ];
    p_rev.extend_from_slice(&tcp_rev);

    let parsed_rev = parse_packet(
        rsoftflowd::packet_parser::DLT_EN10MB,
        &p_rev,
        p_rev.len() as u32,
        p_rev.len() as u32,
        rsoftflowd::common::TrackLevel::Full,
        true,
        TimeVal {
            tv_sec: 1600000005,
            tv_usec: 0,
        },
    )
    .unwrap();

    let field_len =
        |name: &str, ie: &str, key: bool, len: u16| rsoftflowd::cache::layout::compile::FieldSpec {
            name: name.to_string(),
            ie_name: Some(ie.to_string()),
            ie_id: None,
            length: Some(len),
            enterprise_number: None,
            is_flow_key: key,
        };
    let specs = vec![
        field_len("sip", "sourceIPv4Address", true, 4),
        field_len("dip", "destinationIPv4Address", true, 4),
        field_len("start", "flowStartSysUpTime", false, 4),
        field_len("end", "flowEndSysUpTime", false, 4),
        field_len("octets", "octetDeltaCount", false, 4),
        field_len("packets", "packetDeltaCount", false, 4),
        field_len("inif", "ingressInterface", false, 4),
        field_len("egif", "egressInterface", false, 4),
        field_len("dir", "flowDirection", false, 1),
        field_len("reason", "flowEndReason", false, 1),
        field_len("sport", "sourceTransportPort", false, 2),
        field_len("dport", "destinationTransportPort", false, 2),
        field_len("proto", "protocolIdentifier", false, 1),
        field_len("flags", "tcpControlBits", false, 1),
        field_len("ver", "ipVersion", false, 1),
        field_len("tos", "ipClassOfService", false, 1),
    ];
    let settings = Settings {
        mode: TableMode::Bi,
        ipv4_map_ipv6: false,
        icmp_type_code_as_destination_transport_port: false,
        zero_missing_keys: true,
    };
    let layout = compile(&specs, settings).unwrap();
    let mut encoder = LayoutEncoder::new(&layout, TemplateIds::SOFTFLOWD, 10, false).unwrap();
    encoder.record_mode = RecordMode::Split;
    encoder.orientation = Orientation::LowerSide;

    let mut table = LayoutFlowTable::new(&layout);
    table.process(&parsed, 100, &FlowTrackParameters::default());
    table.process(&parsed_rev, 100, &FlowTrackParameters::default());
    let flows: Vec<_> = table.flows.into_values().collect();
    let flow_refs: Vec<&_> = flows.iter().collect();

    let mut layout_param = FlowTrackParameters::default();
    let mut clock = rsoftflowd::cache::layout::export::LayoutClock::new();
    let (messages, exported) = encoder.build_packets(
        &flow_refs,
        &mut layout_param,
        &mut clock,
        1400,
        false,
        &mut 1,
    );
    assert_eq!(exported, 1);

    let layout_data = ipfix_flow_records(&messages[0].bytes);

    assert!(!legacy_data.is_empty());
    assert!(!layout_data.is_empty());

    assert_eq!(legacy_data.len(), layout_data.len());
    for (legacy_rec, layout_rec) in legacy_data.iter().zip(layout_data.iter()) {
        assert_eq!(legacy_rec.len(), layout_rec.len());
        assert_eq!(legacy_rec, layout_rec);
    }
}
