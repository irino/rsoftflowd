// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! `dump-flows` of the preset Cache Layout writes what the fixed flow table writes.

// These tests use the fixed flow table.
#![cfg(feature = "softflowd_compat")]

use rsoftflowd::cache::layout::preset::PresetOptions;
use rsoftflowd::cache::layout::run::LayoutRun;
use rsoftflowd::capture::process_parsed_packet;
use rsoftflowd::common::{FlowTracker, TimeVal, TrackLevel};
use rsoftflowd::exporter::NetflowTarget;
use rsoftflowd::packet_parser::{DLT_EN10MB, ParsedPacket, parse_packet};
use rsoftflowd::stats::render_dump_flows;

/// An Ethernet frame with a UDP or ICMP header: `a` and `b` are the last octets of the ends.
fn frame(v6: bool, proto: u8, a: u8, b: u8, label: Option<u32>) -> Vec<u8> {
    let port = |host: u8| 1000 + u16::from(host);
    let l4: Vec<u8> = if proto == 17 {
        [port(a).to_be_bytes(), port(b).to_be_bytes(), [0, 8], [0, 0]].concat()
    } else {
        vec![8, 0, 0, 0, 0, 0, 0, 0]
    };
    let mut p = vec![2, 0, 0, 0, 0, b, 2, 0, 0, 0, 0, a];
    if let Some(label) = label {
        p.extend_from_slice(&[0x88, 0x47]);
        p.extend_from_slice(&((label << 12) | 0x140).to_be_bytes());
    } else if v6 {
        p.extend_from_slice(&[0x86, 0xdd]);
    } else {
        p.extend_from_slice(&[0x08, 0x00]);
    }
    if v6 {
        // flow label 0x12345
        p.extend_from_slice(&[0x60, 0x01, 0x23, 0x45, 0, l4.len() as u8, proto, 64]);
        for host in [a, b] {
            let mut address = [0u8; 16];
            (address[0], address[1], address[15]) = (0x20, 0x01, host);
            p.extend_from_slice(&address);
        }
    } else {
        p.extend_from_slice(&[0x45, 0, 0, 20 + l4.len() as u8, 0, 0, 0, 0, 64, proto, 0, 0]);
        p.extend_from_slice(&[10, 0, 0, a, 10, 0, 0, b]);
    }
    p.extend_from_slice(&l4);
    p
}

fn parsed(p: &[u8], level: TrackLevel, second: i64) -> ParsedPacket {
    let time = TimeVal {
        tv_sec: 1_700_000_000 + second,
        tv_usec: 1500,
    };
    let len = p.len() as u32;
    parse_packet(DLT_EN10MB, p, len, len, level, true, time).unwrap()
}

/// The dump without the seconds until the expiry, which depend on the clock.
fn without_clock(dump: &str) -> String {
    dump.lines()
        .map(|line| match line.split_once(" in ") {
            Some((head, _)) if line.starts_with("EXPIRY") => head,
            _ => line,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn the_dump_of_the_preset_is_that_of_the_fixed_flow_table() {
    let frames = [
        frame(false, 17, 2, 1, None),
        frame(false, 17, 1, 2, None),
        frame(true, 17, 2, 1, None),
        frame(false, 1, 3, 4, None),
        frame(false, 17, 5, 6, Some(100)),
        frame(false, 17, 5, 6, Some(200)),
    ];
    for level in [
        TrackLevel::IpOnly,
        TrackLevel::IpProto,
        TrackLevel::IpProtoPort,
        TrackLevel::Full,
        TrackLevel::FullVlan,
        TrackLevel::FullVlanEther,
    ] {
        let mut tracker = FlowTracker::new(100);
        tracker.param.track_level = level;
        let mut layout_param = tracker.param.clone();
        let mut run = LayoutRun::preset(&PresetOptions {
            version: 10,
            track_level: level,
            ..PresetOptions::default()
        })
        .unwrap();
        let target = NetflowTarget {
            destinations: Vec::new(),
            version: 10,
            is_loadbalance: false,
        };
        for (second, p) in frames.iter().enumerate() {
            let packet = parsed(p, level, second as i64);
            run.count(&packet, &mut layout_param);
            process_parsed_packet(&mut tracker, packet, true, &target, 0);
        }
        let expected = render_dump_flows(&tracker);
        assert!(expected.contains("ACTIVE seq:"), "{level:?}");
        assert_eq!(
            without_clock(&run.dump()),
            without_clock(&expected),
            "{level:?}"
        );
    }
}
