// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! Tests that NetFlow v1 / v5 of the Layout path carries the same flow records as the fixed
//! flow table (design 6.5, c1 to c8).  The records are compared as their 48 octets, which hold
//! every item of the comparison, sorted: the order and the splitting into datagrams differ.

// These tests use the fixed flow table and its exporter.
#![cfg(feature = "softflowd_compat")]

use rsoftflowd::cache::layout::preset::PresetOptions;
use rsoftflowd::cache::layout::run::LayoutRun;
use rsoftflowd::capture::{RawPacket, flow_cb, layout_cb};
use rsoftflowd::common::{FlowTracker, TimeVal, TrackLevel};
use rsoftflowd::expire::{ExpireMode, expire_all_flows};
use rsoftflowd::exporter::{Destination, ExportSocket, NetflowTarget};
use rsoftflowd::packet_parser::{DLT_EN10MB, ParsedPacket};
use std::net::UdpSocket;
use std::time::Duration;

const START: i64 = 1_600_000_000;
const MAC_A: [u8; 6] = [2, 0, 0, 0, 0, 1];
const MAC_B: [u8; 6] = [2, 0, 0, 0, 0, 2];

/// An Ethernet frame with the VLAN tag and the MPLS labels, if any, before `payload`.
fn frame(reverse: bool, vlan: Option<u16>, labels: &[u32], v6: bool, payload: &[u8]) -> Vec<u8> {
    let (source, destination) = if reverse {
        (MAC_B, MAC_A)
    } else {
        (MAC_A, MAC_B)
    };
    let mut out = [destination, source].concat();
    if let Some(vlan) = vlan {
        out.extend_from_slice(&[0x81, 0]);
        out.extend_from_slice(&vlan.to_be_bytes());
    }
    let ethertype: u16 = match (labels.is_empty(), v6) {
        (false, _) => 0x8847,
        (true, false) => 0x0800,
        (true, true) => 0x86dd,
    };
    out.extend_from_slice(&ethertype.to_be_bytes());
    for (i, label) in labels.iter().enumerate() {
        let bottom = u32::from(i + 1 == labels.len());
        out.extend_from_slice(&((label << 12) | (bottom << 8) | 64).to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

fn ipv4(source: u8, destination: u8, protocol: u8, tos: u8, transport: &[u8]) -> Vec<u8> {
    let mut out = vec![
        0x45,
        tos,
        0,
        20 + transport.len() as u8,
        0,
        0,
        0,
        0,
        64,
        protocol,
        0,
        0,
    ];
    out.extend_from_slice(&[10, 0, 0, source, 10, 0, 0, destination]);
    out.extend_from_slice(transport);
    out
}

fn ipv6_udp() -> Vec<u8> {
    let mut out = vec![0x60, 0, 0, 0, 0, 8, 17, 64];
    for last in [1, 2] {
        out.extend_from_slice(&[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last]);
    }
    out.extend_from_slice(&udp(5, 6));
    out
}

fn udp(source: u16, destination: u16) -> Vec<u8> {
    let [a, b] = source.to_be_bytes();
    let [c, d] = destination.to_be_bytes();
    vec![a, b, c, d, 0, 8, 0, 0]
}

fn tcp(source: u16, destination: u16, flags: u8) -> Vec<u8> {
    let mut out = udp(source, destination)[..4].to_vec();
    out.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 1, 0x50, flags, 16, 0, 0, 0, 0, 0]);
    out
}

/// A plain UDP frame over IPv4 from host 1 to host 2.
fn simple(port: u16) -> Vec<u8> {
    frame(false, None, &[], false, &ipv4(1, 2, 17, 0, &udp(port, 53)))
}

#[derive(Clone, Copy)]
struct Options {
    level: TrackLevel,
    labels: u8,
    direction: Option<[u8; 6]>,
    sample_rate: u32,
    max_l4: Option<usize>,
    max_packet_size: Option<u16>,
}

const PLAIN: Options = Options {
    level: TrackLevel::Full,
    labels: 0,
    direction: None,
    sample_rate: 0,
    max_l4: None,
    max_packet_size: None,
};

/// The datagrams of the export of `rounds` of frames, all flows expiring after each round.
fn export(version: u16, o: Options, rounds: &[Vec<Vec<u8>>], layout_path: bool) -> Vec<Vec<u8>> {
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.connect(receiver.local_addr().unwrap()).unwrap();
    let targets = NetflowTarget {
        destinations: vec![Destination {
            socket: ExportSocket::Udp(sender),
            arg: receiver.local_addr().unwrap().to_string(),
        }],
        version: u32::from(version),
        is_loadbalance: false,
    };

    let mut tracker = FlowTracker::new(8192);
    tracker.param.track_level = o.level;
    tracker.param.max_num_label = o.labels;
    tracker.param.direction_mac = o.direction;
    tracker.param.direction_mac_set = o.direction.is_some();
    tracker.param.sample_rate = o.sample_rate;
    tracker.param.system_boot_time = TimeVal {
        tv_sec: START - 10,
        tv_usec: 0,
    };
    let mut layout = LayoutRun::preset(&PresetOptions {
        track_level: o.level,
        bi_flag: false,
        time_format: 0,
        max_num_label: o.labels,
        version,
        if_index: 3,
    })
    .unwrap();
    layout.set_packet_limits(o.max_packet_size, o.max_l4);

    let mut scratch = ParsedPacket::default();
    let mut datagrams = Vec::new();
    let mut n = 0;
    for round in rounds {
        for data in round {
            let raw = RawPacket {
                linktype: DLT_EN10MB,
                data,
                caplen: data.len() as u32,
                orig_len: data.len() as u32,
                timestamp: TimeVal {
                    tv_sec: START + n / 10,
                    tv_usec: ((n % 10) * 1000) as _,
                },
            };
            n += 1;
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
                flow_cb(&mut tracker, &mut scratch, &raw, true, &targets, 3);
            }
        }
        if layout_path {
            layout.expire(ExpireMode::All, &targets, &mut tracker.param);
        } else {
            expire_all_flows(&mut tracker, &targets, 3);
        }
        let mut buffer = [0; 2048];
        while let Ok(length) = receiver.recv(&mut buffer) {
            datagrams.push(buffer[..length].to_vec());
        }
    }
    datagrams
}

fn header_length(version: u16) -> usize {
    if version == 1 { 16 } else { 24 }
}

fn records(version: u16, datagrams: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = datagrams
        .iter()
        .flat_map(|d| d[header_length(version)..].chunks(48).map(<[u8]>::to_vec))
        .collect();
    out.sort();
    out
}

/// Exports `frames` on both paths with v1 and v5, and returns the number of records of v5.
fn same(o: Options, frames: Vec<Vec<u8>>) -> usize {
    let rounds = [frames];
    let mut count = 0;
    for version in [1, 5] {
        let old = records(version, &export(version, o, &rounds, false));
        let new = records(version, &export(version, o, &rounds, true));
        assert!(!old.is_empty());
        assert_eq!(old, new, "v{version} {:?}", o.level);
        count = old.len();
    }
    count
}

#[test]
fn c1_tcp_and_udp_in_one_and_two_directions() {
    let count = same(
        PLAIN,
        vec![
            frame(
                false,
                None,
                &[],
                false,
                &ipv4(1, 2, 6, 0x10, &tcp(1000, 80, 2)),
            ),
            frame(
                true,
                None,
                &[],
                false,
                &ipv4(2, 1, 6, 0, &tcp(80, 1000, 0x12)),
            ),
            simple(2000),
        ],
    );
    assert_eq!(count, 3);
}

/// A known difference: the fixed flow table keeps the ToS of the first packet only, and writes 0
/// for the other direction; the Layout path writes what that direction had.
#[test]
fn c1_the_tos_of_the_second_direction_is_the_one_known_difference() {
    let rounds = [vec![
        frame(
            false,
            None,
            &[],
            false,
            &ipv4(1, 2, 17, 0x10, &udp(1000, 53)),
        ),
        frame(
            true,
            None,
            &[],
            false,
            &ipv4(2, 1, 17, 0x20, &udp(53, 1000)),
        ),
    ]];
    let old = records(5, &export(5, PLAIN, &rounds, false));
    let mut new = records(5, &export(5, PLAIN, &rounds, true));
    let tos = |r: &Vec<u8>| r[39];
    assert_eq!(old.iter().map(tos).collect::<Vec<_>>(), [0x10, 0]);
    assert_eq!(new.iter().map(tos).collect::<Vec<_>>(), [0x10, 0x20]);
    new[1][39] = 0;
    assert_eq!(old, new);
}

#[test]
fn c2_icmp_type_and_code_are_the_destination_port() {
    let icmp = |kind: u8, code: u8| [kind, code, 0, 0, 0, 0, 0, 0];
    same(
        PLAIN,
        vec![
            frame(false, None, &[], false, &ipv4(1, 2, 1, 0, &icmp(8, 0))),
            frame(true, None, &[], false, &ipv4(2, 1, 1, 0, &icmp(0, 0))),
            frame(false, None, &[], false, &ipv4(1, 3, 1, 0, &icmp(3, 1))),
        ],
    );
}

#[test]
fn c3_every_track_level_with_vlan_mpls_and_direction() {
    let udp_ip = ipv4(1, 2, 17, 0, &udp(1000, 53));
    let back = ipv4(2, 1, 17, 0, &udp(53, 1000));
    let frames = vec![
        simple(1000),
        simple(1001),
        frame(true, None, &[], false, &back),
        frame(false, Some(5), &[], false, &udp_ip),
        frame(false, Some(6), &[], false, &udp_ip),
        frame(false, None, &[100], false, &udp_ip),
        frame(false, None, &[200, 300], false, &udp_ip),
    ];
    for level in [
        TrackLevel::IpOnly,
        TrackLevel::IpProto,
        TrackLevel::IpProtoPort,
        TrackLevel::Full,
        TrackLevel::FullVlan,
        TrackLevel::FullVlanEther,
    ] {
        for labels in [0, 2] {
            same(
                Options {
                    level,
                    labels,
                    ..PLAIN
                },
                frames.clone(),
            );
        }
    }
    same(
        Options {
            level: TrackLevel::FullVlanEther,
            direction: Some(MAC_B),
            ..PLAIN
        },
        frames,
    );
}

#[test]
fn c4_ipv6_is_not_exported() {
    let count = same(
        PLAIN,
        vec![simple(1), frame(false, None, &[], true, &ipv6_udp())],
    );
    assert_eq!(count, 1);
}

fn assert_datagrams(o: Options, v1: usize, v5: usize) {
    let rounds = [(0..70).map(|n| simple(1000 + n)).collect::<Vec<_>>()];
    for (version, most) in [(1, v1), (5, v5)] {
        let old = records(version, &export(version, o, &rounds, false));
        let datagrams = export(version, o, &rounds, true);
        for d in &datagrams {
            let count = usize::from(d[3]);
            assert!(count <= most, "v{version}: {count} records");
            assert_eq!(d.len(), header_length(version) + 48 * count);
        }
        assert_eq!(records(version, &datagrams), old);
    }
}

#[test]
fn c5_seventy_flows_are_split_at_the_records_of_the_format() {
    assert_datagrams(PLAIN, 24, 30);
}

#[test]
fn c6_datagrams_fit_the_payload_and_the_packet_size() {
    assert_datagrams(
        Options {
            max_l4: Some(512),
            ..PLAIN
        },
        10,
        10,
    );
    assert_datagrams(
        Options {
            max_packet_size: Some(540),
            ..PLAIN
        },
        10,
        10,
    );
}

#[test]
fn c7_the_v5_header_has_the_sampling_rate() {
    let o = Options {
        sample_rate: 10,
        ..PLAIN
    };
    let rounds = [(0..30).map(|n| simple(1000 + n)).collect::<Vec<_>>()];
    for layout_path in [false, true] {
        let datagrams = export(5, o, &rounds, layout_path);
        assert_eq!(datagrams[0][22..24], [0x40, 0x0a]);
    }
    same(o, rounds[0].clone());
}

#[test]
fn c8_the_second_export_continues_the_flow_sequence() {
    let rounds = [vec![simple(1), simple(2)], vec![simple(3)]];
    for layout_path in [false, true] {
        let datagrams = export(5, PLAIN, &rounds, layout_path);
        let sequences: Vec<&[u8]> = datagrams.iter().map(|d| &d[16..20]).collect();
        assert_eq!(sequences, [[0, 0, 0, 0], [0, 0, 0, 2]]);
    }
}
