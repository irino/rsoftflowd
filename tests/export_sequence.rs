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
use rsoftflowd::exporter::export_common::set_pkts_until_template;
use rsoftflowd::exporter::{Destination, ExportSocket, NetflowTarget, SendParameter, send_flows};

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
