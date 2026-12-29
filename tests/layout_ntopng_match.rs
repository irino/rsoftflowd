// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! Tests that the ntopng export of the Layout path carries the same TLV records as that of the
//! fixed flow table (design 6.6).

// These tests use the fixed flow table and the ntopng exporter.
#![cfg(all(feature = "softflowd_compat", feature = "ntopng"))]

use rsoftflowd::cache::layout::preset::PresetOptions;
use rsoftflowd::cache::layout::run::LayoutRun;
use rsoftflowd::capture::{RawPacket, flow_cb, layout_cb};
use rsoftflowd::common::{FlowTracker, TimeVal, TrackLevel};
use rsoftflowd::expire::{ExpireMode, expire_all_flows};
use rsoftflowd::exporter::{Destination, ExportSocket, NetflowTarget};
use rsoftflowd::packet_parser::{DLT_EN10MB, ParsedPacket};

/// The version number that stands for ntopng.
const NTOPNG: u32 = 0x7fff_0001;

/// An Ethernet frame with a UDP datagram over IPv4 or IPv6, from host 1 to 2 or back.
fn frame(v6: bool, reverse: bool, vlan: u16) -> Vec<u8> {
    let (from, to) = if reverse { (2, 1) } else { (1, 2) };
    let mut out = vec![2, 0, 0, 0, 0, to, 2, 0, 0, 0, 0, from, 0x81, 0];
    out.extend_from_slice(&vlan.to_be_bytes());
    if v6 {
        out.extend_from_slice(&[0x86, 0xdd, 0x60, 0, 0, 0, 0, 8, 17, 64]);
        for host in [from, to] {
            out.extend_from_slice(&[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, host]);
        }
    } else {
        out.extend_from_slice(&[8, 0, 0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0]);
        out.extend_from_slice(&[10, 0, 0, from, 10, 0, 0, to]);
    }
    out.extend_from_slice(&[0, from, 0, to, 0, 8, 0, 0]);
    out
}

/// The records of the TLV messages for `frames`, sorted.
fn export(level: TrackLevel, frames: &[Vec<u8>], layout_path: bool) -> Vec<Vec<u8>> {
    let context = zmq::Context::new();
    let receiver = context.socket(zmq::SUB).unwrap();
    // In the process: no network is needed.
    receiver.bind("inproc://ntopng").unwrap();
    receiver.set_subscribe(b"flow").unwrap();
    receiver.set_rcvtimeo(500).unwrap();
    let endpoint = "inproc://ntopng".to_string();
    // XPUB sends as PUB does, and shows when the subscription has arrived.
    let socket = context.socket(zmq::XPUB).unwrap();
    socket.connect(&endpoint).unwrap();
    socket.set_rcvtimeo(5000).unwrap();
    // The subscriber sends its subscription when it takes up the new connection.
    assert!(receiver.recv_bytes(zmq::DONTWAIT).is_err());
    assert_eq!(socket.recv_bytes(0).unwrap(), b"\x01flow");
    let targets = NetflowTarget {
        destinations: vec![Destination {
            socket: ExportSocket::Zmq {
                context: context.clone(),
                socket,
            },
            arg: endpoint,
        }],
        version: NTOPNG,
        is_loadbalance: false,
    };

    let mut tracker = FlowTracker::new(8192);
    tracker.param.track_level = level;
    let mut layout = LayoutRun::ntopng(&PresetOptions {
        track_level: level,
        bi_flag: false,
        time_format: 0,
        max_num_label: 0,
        version: 10,
        if_index: 0,
    })
    .unwrap();
    let mut scratch = ParsedPacket::default();
    for data in frames {
        let raw = RawPacket {
            linktype: DLT_EN10MB,
            data,
            caplen: data.len() as u32,
            orig_len: data.len() as u32,
            timestamp: TimeVal {
                tv_sec: 1_600_000_000,
                tv_usec: 0,
            },
        };
        if layout_path {
            layout_cb(
                &mut tracker,
                &mut layout,
                &mut scratch,
                &raw,
                true,
                &targets,
            );
        } else {
            flow_cb(&mut tracker, &mut scratch, &raw, true, &targets, 0);
        }
    }
    if layout_path {
        layout.expire(ExpireMode::All, &targets, &mut tracker.param);
    } else {
        expire_all_flows(&mut tracker, &targets, 0);
    }

    let mut records = Vec::new();
    while let Ok(parts) = receiver.recv_multipart(0) {
        // After the version and the format, each record ends with the octet 1.
        let mut rest = &parts[1][2..];
        let mut record = Vec::new();
        while let Some(&kind) = rest.first() {
            if kind == 1 {
                records.push(std::mem::take(&mut record));
                rest = &rest[1..];
                continue;
            }
            let size = |t: u8| match t {
                2 => 1,
                3 => 2,
                4 => 4,
                5 => 8,
                _ => panic!("type {t}"),
            };
            let key = size(kind >> 4);
            let length = 1
                + key
                + if kind & 0xf == 11 {
                    2 + usize::from(u16::from_be_bytes([rest[1 + key], rest[2 + key]]))
                } else {
                    size(kind & 0xf)
                };
            record.extend_from_slice(&rest[..length]);
            rest = &rest[length..];
        }
    }
    records.sort();
    records
}

#[test]
fn the_tlv_records_of_the_two_paths_are_the_same() {
    let one_way = [
        frame(false, false, 5),
        frame(false, false, 6),
        frame(true, false, 5),
    ];
    let both = [frame(false, false, 5), frame(false, true, 5)];
    assert_eq!(
        export(TrackLevel::Full, &both, true),
        export(TrackLevel::Full, &both, false)
    );
    for level in [
        TrackLevel::Full,
        TrackLevel::FullVlan,
        TrackLevel::FullVlanEther,
    ] {
        let old = export(level, &one_way, false);
        assert!(old.len() >= 2, "{level:?}");
        assert_eq!(export(level, &one_way, true), old, "{level:?}");
    }
}

/// A known difference with `-T vlan`: the fixed flow table keeps the VLAN of each direction in
/// its flow key, and so makes one flow for each direction; the Layout path makes one flow.
#[test]
fn the_two_directions_of_a_vlan_are_one_record() {
    let both = [frame(false, false, 5), frame(false, true, 5)];
    assert_eq!(export(TrackLevel::FullVlan, &both, false).len(), 2);
    assert_eq!(export(TrackLevel::FullVlan, &both, true).len(), 1);
}
