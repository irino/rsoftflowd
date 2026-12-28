// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The MPLS label stack section Information Elements (70 to 79) of IPFIX: each is 3 octets,
//! the Label (20 bits), the Experimental bits (3 bits) and the Bottom of Stack bit, without
//! the TTL (the IANA registry of IPFIX Information Elements, mplsTopLabelStackSection).
//!
//! This is a test binary of its own on purpose: the exporter sends the templates only when a
//! process-wide counter (`pkts_until_template`) has run out (see `ipfix_biflow_icmp.rs`).

mod common;

use std::net::UdpSocket;
use std::time::Duration;

use byteorder::{BigEndian, ByteOrder};

use rsoftflowd::common::{FlowTrackParameters, TimeVal};
#[cfg(feature = "softflowd_compat")]
use rsoftflowd::exporter::export_common::set_pkts_until_template;
use rsoftflowd::exporter::{Destination, ExportSocket, NetflowTarget};
#[cfg(feature = "softflowd_compat")]
use rsoftflowd::exporter::{SendParameter, send_flows};

use rsoftflowd::cache::layout::preset::PresetOptions;
use rsoftflowd::cache::layout::run::LayoutRun;
use rsoftflowd::expire::ExpireMode;
use rsoftflowd::packet_parser::parse_packet;

const TEMPLATE_IPV4: u16 = 1024;

/// The 32-bit label stack entry as it is on the wire: Label (20), Exp (3), S (1), TTL (8).
fn shim(label: u32, exp: u32, bottom: u32, ttl: u32) -> u32 {
    (label << 12) | (exp << 9) | (bottom << 8) | ttl
}

#[cfg(feature = "softflowd_compat")]
/// Sends one IPv4 flow with the label stack `labels`, `max_num_label` of them exported.
fn export_flow_with_labels(labels: &[u32], max_num_label: u8) -> Vec<u8> {
    let recv_socket = UdpSocket::bind("127.0.0.1:0").expect("Failed to bind the receiver");
    let recv_addr = recv_socket.local_addr().unwrap();
    let send_socket = UdpSocket::bind("127.0.0.1:0").expect("Failed to bind the sender");
    send_socket.connect(recv_addr).unwrap();

    let targets = NetflowTarget {
        destinations: vec![Destination {
            socket: ExportSocket::Udp(send_socket),
            arg: recv_addr.to_string(),
        }],
        version: 10,
        is_loadbalance: false,
    };
    let mut flow = common::make_dummy_flow();
    flow.octets = [1000, 0];
    flow.packets = [10, 0];
    let key = std::sync::Arc::make_mut(&mut flow.key);
    key.mpls_label_depth = labels.len() as u8;
    key.mpls_labels[..labels.len()].copy_from_slice(labels);
    let flow_refs = vec![&flow];
    let mut param = FlowTrackParameters {
        system_boot_time: TimeVal {
            tv_sec: 1599999900,
            tv_usec: 0,
        },
        adjust_time: true,
        last_packet_time: TimeVal {
            tv_sec: 1600000010,
            tv_usec: 0,
        },
        max_num_label,
        ..Default::default()
    };
    let sp = SendParameter {
        flows: &flow_refs,
        target: &targets,
        ifidx: 1,
        param: &mut param,
        verbose: false,
    };

    set_pkts_until_template(0);
    assert!(send_flows(sp) > 0, "send_flows returned an error");

    let mut buf = [0u8; 2048];
    recv_socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let (len, _) = recv_socket
        .recv_from(&mut buf)
        .expect("Failed to receive the IPFIX packet");
    buf[..len].to_vec()
}

/// The fields of the template `wanted` as (ie, length).
fn ipfix_template(packet: &[u8], wanted: u16) -> Vec<(u16, u16)> {
    let mut off = 16; // the header of IPFIX
    while off + 4 <= packet.len() {
        let set_id = BigEndian::read_u16(&packet[off..]);
        let set_len = BigEndian::read_u16(&packet[off + 2..]) as usize;
        if set_id == 2 {
            let end = off + set_len;
            let mut p = off + 4;
            while p + 4 <= end {
                let id = BigEndian::read_u16(&packet[p..]);
                if id < 256 {
                    break; // padding
                }
                let count = BigEndian::read_u16(&packet[p + 2..]) as usize;
                p += 4;
                let mut fields = Vec::new();
                for _ in 0..count {
                    let ie = BigEndian::read_u16(&packet[p..]);
                    let len = BigEndian::read_u16(&packet[p + 2..]);
                    p += 4;
                    if ie & 0x8000 != 0 {
                        p += 4; // the private enterprise number
                    }
                    fields.push((ie & !0x8000, len));
                }
                if id == wanted {
                    return fields;
                }
            }
        }
        off += set_len;
    }
    panic!("template {wanted} not found");
}

/// The first record of the data set `wanted`.
fn first_record(packet: &[u8], wanted: u16, record_len: usize) -> Vec<u8> {
    let mut off = 16;
    while off + 4 <= packet.len() {
        let set_id = BigEndian::read_u16(&packet[off..]);
        let set_len = BigEndian::read_u16(&packet[off + 2..]) as usize;
        if set_id == wanted {
            return packet[off + 4..off + 4 + record_len].to_vec();
        }
        off += set_len;
    }
    panic!("data set {wanted} not found");
}

fn export_flow_with_labels_layout(labels: &[u32], max_num_label: u8) -> Vec<u8> {
    let recv_socket = UdpSocket::bind("127.0.0.1:0").expect("Failed to bind the receiver");
    let recv_addr = recv_socket.local_addr().unwrap();
    let send_socket = UdpSocket::bind("127.0.0.1:0").expect("Failed to bind the sender");
    send_socket.connect(recv_addr).unwrap();

    let targets = NetflowTarget {
        destinations: vec![Destination {
            socket: ExportSocket::Udp(send_socket),
            arg: recv_addr.to_string(),
        }],
        version: 10,
        is_loadbalance: false,
    };

    let opts = PresetOptions {
        track_level: rsoftflowd::common::TrackLevel::Full,
        bi_flag: false,
        time_format: 0,
        max_num_label,
        version: 10,
        if_index: 1,
    };
    let mut run = LayoutRun::preset(&opts).unwrap();
    let mut param = FlowTrackParameters {
        system_boot_time: TimeVal {
            tv_sec: 1599999900,
            tv_usec: 0,
        },
        adjust_time: true,
        last_packet_time: TimeVal {
            tv_sec: 1600000010,
            tv_usec: 0,
        },
        max_num_label,
        ..Default::default()
    };

    let mut p = vec![0u8; 14];
    p[12] = 0x88;
    p[13] = 0x47;
    for &label in labels {
        p.extend_from_slice(&label.to_be_bytes());
    }
    p.extend_from_slice(&[
        0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 192, 168, 1, 100, 192, 168, 1, 200,
    ]);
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

    run.count(&parsed, &mut param);
    let expired = run.expire(ExpireMode::All, &targets, &mut param);
    assert!(expired > 0);

    let mut buf = [0u8; 2048];
    recv_socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let (len, _) = recv_socket
        .recv_from(&mut buf)
        .expect("Failed to receive the IPFIX packet");
    buf[..len].to_vec()
}

#[cfg(feature = "softflowd_compat")]
#[test]
fn test_mpls_label_stack_sections_are_exported_without_the_ttl() {
    // Label 0x12345, Exp 5, not the bottom, TTL 64; then label 0x00678, Exp 0, the bottom, TTL 63.
    let labels = [shim(0x12345, 5, 0, 64), shim(0x00678, 0, 1, 63)];
    let packet = export_flow_with_labels(&labels, 2);

    let fields = ipfix_template(&packet, TEMPLATE_IPV4);
    let tail: Vec<(u16, u16)> = fields[fields.len() - 2..].to_vec();
    assert_eq!(tail, [(70, 3), (71, 3)], "the MPLS fields of the template");

    let record_len: usize = fields.iter().map(|f| f.1 as usize).sum();
    let record = first_record(&packet, TEMPLATE_IPV4, record_len);
    let sections = &record[record_len - 6..];
    // Label (20 bits) | Exp (3 bits) | S (1 bit)
    assert_eq!(
        sections,
        [0x12, 0x34, 0x5a, 0x00, 0x67, 0x81],
        "mplsTopLabelStackSection and mplsLabelStackSection2"
    );
}

#[test]
fn test_layout_mpls_label_stack_sections_are_exported_without_the_ttl() {
    let labels = [shim(0x12345, 5, 0, 64), shim(0x00678, 0, 1, 63)];
    let packet = export_flow_with_labels_layout(&labels, 2);

    let fields = ipfix_template(&packet, TEMPLATE_IPV4);
    let tail: Vec<(u16, u16)> = fields[fields.len() - 2..].to_vec();
    assert_eq!(tail, [(70, 3), (71, 3)], "the MPLS fields of the template");

    let record_len: usize = fields.iter().map(|f| f.1 as usize).sum();
    let record = first_record(&packet, TEMPLATE_IPV4, record_len);
    let sections = &record[record_len - 6..];
    assert_eq!(
        sections,
        [0x12, 0x34, 0x5a, 0x00, 0x67, 0x81],
        "the MPLS label stack sections on the wire"
    );
}
