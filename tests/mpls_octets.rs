// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! `--mpls-octets`: whether the octet counts include the MPLS label stack.
//!
//! C counts the octets of a packet from the end of the data link header, so the label stack
//! (4 bytes for each label) is in them.  That is the default (`include`); `exclude` counts
//! the IP packet only.

use std::net::UdpSocket;
use std::process::Command;
use std::time::Duration;

/// The length of the IPv4/UDP packet of the test: 20 bytes of IPv4, 8 of UDP and 4 of data.
const IP_LENGTH: u32 = 32;

/// A pcap file with `packets` Ethernet frames, each with `labels` MPLS label stack entries
/// (none: a plain IPv4 frame) in front of an IPv4/UDP packet of the same flow.
fn pcap_file(tag: &str, labels: usize, packets: u32) -> std::path::PathBuf {
    let mut pcap = Vec::new();
    pcap.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
    pcap.extend_from_slice(&2u16.to_le_bytes());
    pcap.extend_from_slice(&4u16.to_le_bytes());
    pcap.extend_from_slice(&0i32.to_le_bytes());
    pcap.extend_from_slice(&0u32.to_le_bytes());
    pcap.extend_from_slice(&65535u32.to_le_bytes());
    pcap.extend_from_slice(&1u32.to_le_bytes()); // Ethernet
    for i in 0..packets {
        let mut frame = vec![0x02, 0, 0, 0, 0, 0x02, 0x02, 0, 0, 0, 0, 0x01];
        frame.extend_from_slice(if labels == 0 {
            &[0x08, 0x00]
        } else {
            &[0x88, 0x47]
        });
        for n in 0..labels {
            let bottom = u32::from(n + 1 == labels);
            frame.extend_from_slice(&(0x12345u32 << 12 | bottom << 8 | 64).to_be_bytes());
        }
        frame.extend_from_slice(&[0x45, 0, 0, IP_LENGTH as u8, 0, 1, 0, 0, 64, 17, 0, 0]);
        frame.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        frame.extend_from_slice(&[0x07, 0xd0, 0, 53, 0, 12, 0, 0, b'a', b'b', b'c', b'd']);
        for field in [1000 + i, 500_000, frame.len() as u32, frame.len() as u32] {
            pcap.extend_from_slice(&field.to_le_bytes());
        }
        pcap.extend_from_slice(&frame);
    }
    let dir = std::env::temp_dir().join(format!(
        "rsoftflowd_mpls_octets_{tag}_{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("mpls.pcap");
    std::fs::write(&path, pcap).unwrap();
    path
}

/// The `dOctets` and the `dPkts` of the only flow record that `rsoftflowd -v 5 -r` exports.
fn octets_and_packets(tag: &str, labels: usize, packets: u32, extra: &[&str]) -> (u32, u32) {
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_rsoftflowd"))
        .arg("-r")
        .arg(pcap_file(tag, labels, packets))
        .args(["-v", "5", "-n"])
        .arg(receiver.local_addr().unwrap().to_string())
        .args(extra)
        .output()
        .expect("failed to run rsoftflowd");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut dgram = [0u8; 2048];
    let len = receiver.recv(&mut dgram).expect("no datagram");
    // NetFlow v5: the header is 24 bytes, a record 48; dPkts is at 16 and dOctets at 20.
    assert_eq!(u16::from_be_bytes([dgram[0], dgram[1]]), 5);
    assert_eq!(len, 24 + 48);
    let record = &dgram[24..];
    (
        u32::from_be_bytes(record[20..24].try_into().unwrap()),
        u32::from_be_bytes(record[16..20].try_into().unwrap()),
    )
}

#[test]
fn test_d64_the_octets_include_the_label_stack_by_default() {
    for labels in [1, 2, 3] {
        let tag = format!("default{labels}");
        let (octets, packets) = octets_and_packets(&tag, labels, 3, &[]);
        assert_eq!(packets, 3);
        assert_eq!(
            octets,
            3 * (IP_LENGTH + 4 * labels as u32),
            "{labels} labels"
        );
        // The same as `include`.
        let tag = format!("include{labels}");
        let included = octets_and_packets(&tag, labels, 3, &["--mpls-octets=include"]);
        assert_eq!(included.0, octets);
    }
}

#[test]
fn test_d65_exclude_counts_the_ip_packet_only() {
    for labels in [1, 2, 3] {
        let tag = format!("exclude{labels}");
        let (octets, packets) = octets_and_packets(&tag, labels, 3, &["--mpls-octets", "exclude"]);
        assert_eq!(packets, 3);
        assert_eq!(octets, 3 * IP_LENGTH, "{labels} labels");
    }
}

#[test]
fn test_d65_a_packet_without_labels_is_not_changed() {
    for extra in [&[][..], &["--mpls-octets=exclude"][..]] {
        let (octets, _) = octets_and_packets("plain", 0, 3, extra);
        assert_eq!(octets, 3 * IP_LENGTH);
    }
}

#[test]
fn test_d65_an_unknown_mode_is_refused() {
    let out = Command::new(env!("CARGO_BIN_EXE_rsoftflowd"))
        .args(["-r", "/nonexistent", "--mpls-octets=none"])
        .output()
        .expect("failed to run rsoftflowd");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Invalid MPLS octets mode (include or exclude)"),
        "{stderr}"
    );
}
