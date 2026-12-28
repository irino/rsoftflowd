// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The Information Elements of the flow times with `-A`.
//!
//! This is a test binary of its own because the templates depend on a process-wide counter.

// These tests use the exporter of src/compat/.
#![cfg(feature = "softflowd_compat")]

mod common;

use std::net::UdpSocket;
use std::time::Duration;

use byteorder::{BigEndian, ByteOrder};

use rsoftflowd::common::FlowTrackParameters;
use rsoftflowd::exporter::export_common::set_pkts_until_template;
use rsoftflowd::exporter::{Destination, ExportSocket, NetflowTarget, SendParameter, send_flows};

/// Sends one flow with `-A format` and returns the datagram.
fn message(format: u8) -> Vec<u8> {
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
        version: 10,
        is_loadbalance: false,
    };
    let mut flow = common::make_dummy_flow();
    flow.octets = [100, 0];
    flow.packets = [1, 0];
    let mut param = FlowTrackParameters {
        time_format: format,
        ..Default::default()
    };
    set_pkts_until_template(0);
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
}

#[test]
fn micro_and_nano_have_their_own_elements() {
    for (format, expected) in [(b'M', [154, 155]), (b'n', [156, 157])] {
        let packet = message(format);
        // The first Set is the Template Set; its first Template Record follows the two headers.
        assert_eq!(BigEndian::read_u16(&packet[16..]), 2);
        let count = usize::from(BigEndian::read_u16(&packet[22..]));
        let mut at = 24;
        let mut times = Vec::new();
        // The offset of the first time field in a Data Record.
        let mut offset = 0;
        for _ in 0..count {
            let ie = BigEndian::read_u16(&packet[at..]);
            if times.is_empty() && !(150..=157).contains(&ie) {
                offset += usize::from(BigEndian::read_u16(&packet[at + 2..]));
            }
            // An element of an enterprise has its number after the length.
            at += if ie & 0x8000 != 0 { 8 } else { 4 };
            if (150..=157).contains(&ie) {
                times.push(ie);
            }
        }
        assert_eq!(times, expected);

        // The Data Set of the IPv4 flow Template.  Only the microseconds have the low 11 bits
        // of the fraction cleared (RFC 7011 section 6.1.9).
        let mut set = 16;
        while BigEndian::read_u16(&packet[set..]) != 1024 {
            set += usize::from(BigEndian::read_u16(&packet[set + 2..]));
        }
        let fraction = BigEndian::read_u32(&packet[set + 4 + offset + 4..]);
        assert_eq!(fraction & 0x7ff == 0, format == b'M', "{fraction:#x}");
    }
}
