// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The Sequence Number of IPFIX (RFC 7011 section 3.1) and the count of NetFlow v9 (RFC 3954
//! section 5.1).
//!
//! This is a test binary of its own because the templates depend on a process-wide counter.

mod common;

use std::net::UdpSocket;
use std::time::Duration;

use byteorder::{BigEndian, ByteOrder};

use rsoftflowd::common::FlowTrackParameters;
#[cfg(feature = "softflowd_compat")]
use rsoftflowd::exporter::export_common::set_pkts_until_template;
use rsoftflowd::exporter::{Destination, ExportSocket, NetflowTarget};
#[cfg(feature = "softflowd_compat")]
use rsoftflowd::exporter::{SendParameter, send_flows};

#[cfg(feature = "softflowd_compat")]
/// Sends one flow with one direction twice and returns the two datagrams.
fn two_messages(version: u32) -> [Vec<u8>; 2] {
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.connect(receiver.local_addr().unwrap()).unwrap();
    let target = NetflowTarget {
        destinations: vec![Destination {
            socket: ExportSocket::Udp(sender),
            arg: receiver.local_addr().unwrap().to_string(),
        }],
        version,
        is_loadbalance: false,
    };
    let mut flow = common::make_dummy_flow();
    flow.octets = [100, 0];
    flow.packets = [1, 0];
    let mut param = FlowTrackParameters::default();
    set_pkts_until_template(0);
    [0, 1].map(|_| {
        let sent = send_flows(SendParameter {
            flows: &[&flow],
            target: &target,
            ifidx: 0,
            param: &mut param,
            verbose: false,
        });
        assert_eq!(sent, 1);
        let mut buffer = [0; 2048];
        let length = receiver.recv(&mut buffer).unwrap();
        buffer[..length].to_vec()
    })
}

use rsoftflowd::cache::layout::preset::PresetOptions;
use rsoftflowd::cache::layout::run::LayoutRun;
use rsoftflowd::common::TimeVal;
use rsoftflowd::expire::ExpireMode;
use rsoftflowd::packet_parser::parse_packet;

/// Sends one flow with one direction twice using LayoutRun and returns the two datagrams.
fn two_layout_messages(version: u32) -> [Vec<u8>; 2] {
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.connect(receiver.local_addr().unwrap()).unwrap();
    let target = NetflowTarget {
        destinations: vec![Destination {
            socket: ExportSocket::Udp(sender),
            arg: receiver.local_addr().unwrap().to_string(),
        }],
        version,
        is_loadbalance: false,
    };

    let opts = PresetOptions {
        track_level: rsoftflowd::common::TrackLevel::Full,
        bi_flag: false,
        time_format: 0,
        max_num_label: 0,
        version: version as u16,
        if_index: 0,
    };
    let mut run = LayoutRun::preset(&opts).unwrap();
    let mut param = FlowTrackParameters::default();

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

    [0, 1].map(|_| {
        run.count(&parsed, &mut param);
        let expired = run.expire(ExpireMode::All, &target, &mut param);
        assert!(expired > 0);
        let mut buffer = [0; 2048];
        let length = receiver.recv(&mut buffer).unwrap();
        buffer[..length].to_vec()
    })
}

#[cfg(feature = "softflowd_compat")]
#[test]
fn the_sequence_number_and_the_count_follow_the_rfcs() {
    let [first, second] = two_messages(10);
    assert_eq!(BigEndian::read_u32(&first[8..]), 0);
    // One Flow Data Record and one Options Data Record.
    assert_eq!(BigEndian::read_u32(&second[8..]), 2);

    let [first, second] = two_messages(9);
    // Four Template Records, one Options Template Record, one Options and one Flow Data Record.
    assert_eq!(BigEndian::read_u16(&first[2..]), 7);
    assert_eq!(BigEndian::read_u16(&second[2..]), 1);
}

#[test]
fn the_layout_sequence_number_and_the_count_follow_the_rfcs() {
    let [first, second] = two_layout_messages(10);
    assert_eq!(BigEndian::read_u32(&first[8..]), 0);
    assert_eq!(BigEndian::read_u32(&second[8..]), 2);

    let [first, second] = two_layout_messages(9);
    assert_eq!(BigEndian::read_u16(&first[2..]), 7);
    assert_eq!(BigEndian::read_u16(&second[2..]), 1);
}
