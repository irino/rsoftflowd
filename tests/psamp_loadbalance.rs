// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! PSAMP with -l: the destinations are collectors of their own, for example several softflowd
//! processes that make IPFIX flows of the samples.
//!
//! This is a test binary of its own because the PSAMP exporter has process-wide state.

use std::net::UdpSocket;
use std::time::Duration;

use byteorder::{BigEndian, ByteOrder};

use rsoftflowd::common::{FlowTrackParameters, TimeVal};
use rsoftflowd::exporter::psamp::{reset_psamp_state, send_psamp};
use rsoftflowd::exporter::{Destination, ExportSocket, NetflowTarget};

/// The Set ID of a Template Set.
const TEMPLATE_SET_ID: u16 = 2;

#[test]
fn psamp_with_loadbalance() {
    let receivers = [0, 1].map(|_| {
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        receiver
    });
    let destinations = receivers
        .iter()
        .map(|receiver| {
            let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
            sender.connect(receiver.local_addr().unwrap()).unwrap();
            Destination {
                socket: ExportSocket::Udp(sender),
                arg: receiver.local_addr().unwrap().to_string(),
            }
        })
        .collect();
    let target = NetflowTarget {
        destinations,
        version: 0x7fff_0000,
        is_loadbalance: true,
    };
    let param = FlowTrackParameters::default();
    reset_psamp_state();
    let time = TimeVal {
        tv_sec: 1_700_000_000,
        tv_usec: 0,
    };
    for total in 1..=40 {
        assert_eq!(send_psamp(&[0; 64], 64, time, &target, total, &param), 1);
    }

    for receiver in &receivers {
        let mut buffer = [0; 2048];
        let mut templates = 0;
        let mut records = 0;
        while let Ok(length) = receiver.recv(&mut buffer) {
            assert!(length > 20);
            // RFC 7011 section 3.1: the records sent to this destination before.
            assert_eq!(BigEndian::read_u32(&buffer[8..]), records);
            if BigEndian::read_u16(&buffer[16..]) == TEMPLATE_SET_ID {
                templates += 1;
            } else {
                assert!(templates > 0, "data before its template");
                records += 1;
            }
        }
        // A template is sent for every 16 samples.
        assert_eq!(templates, 3);
    }
}
