// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! A Cache with a `cacheLayout` in the file of `--config` makes the flows and the Template of
//! the file, and not those of the command line.  A pcap file is read and the IPFIX messages that
//! arrive at a UDP socket are decoded.

use std::net::UdpSocket;
use std::process::{Command, Output};
use std::time::Duration;

use byteorder::{BigEndian, ByteOrder};

/// The Template ID of the Layout of a configuration file (`TEMPLATE_ID` of `run.rs`).
const LAYOUT_TEMPLATE_ID: u16 = 512;

/// An Ethernet, IPv4 and UDP or TCP packet whose IP total length is `ip_len`.
fn packet(protocol: u8, src: [u8; 4], dst: [u8; 4], ip_len: u16) -> Vec<u8> {
    let mut p = vec![0u8; 14];
    p[12] = 0x08;
    let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, protocol, 0, 0];
    BigEndian::write_u16(&mut ip[2..4], ip_len);
    ip.extend_from_slice(&src);
    ip.extend_from_slice(&dst);
    p.extend_from_slice(&ip);
    let mut l4 = vec![0u8; usize::from(ip_len) - 20];
    BigEndian::write_u16(&mut l4[0..2], 1234);
    BigEndian::write_u16(&mut l4[2..4], 80);
    if protocol == 6 {
        l4[12] = 0x50; // the length of the TCP header
        l4[13] = 0x10; // ACK
    }
    p.extend_from_slice(&l4);
    p
}

fn pcap(packets: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&65535u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // Ethernet
    for (i, data) in packets.iter().enumerate() {
        out.extend_from_slice(&(1_600_000_000 + i as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(data);
    }
    out
}

fn config(port: u16, version: &str) -> String {
    format!(
        r#"{{
  "observationPoint": [{{"name": "P", "observationDomainId": 7, "selectionProcess": ["S"]}}],
  "selectionProcess": [{{"name": "S", "selector": [{{"name": "all", "selectAll": [null]}}],
     "cache": "C"}}],
  "cache": [{{"name": "C", "timeoutCache": {{"maxFlows": 100, "activeTimeout": 600,
      "idleTimeout": 60,
      "cacheLayout": {{"cacheField": [
        {{"name": "src", "ieName": "sourceIPv4Address", "isFlowKey": [null]}},
        {{"name": "dst", "ieName": "destinationIPv4Address", "isFlowKey": [null]}},
        {{"name": "proto", "ieName": "protocolIdentifier", "isFlowKey": [null]}},
        {{"name": "octets", "ieName": "octetDeltaCount"}},
        {{"name": "packets", "ieName": "packetDeltaCount"}}]}}}},
     "exportingProcess": ["E"]}}],
  "exportingProcess": [{{"name": "E", "splitSharedInformationElements": false,
     "destination": [{{"name": "D",
     "udpExporter": {{"destinationIPAddress": "127.0.0.1", "destinationPort": {port},
       "ipfixVersion": {version}}}}}]}}]
}}"#
    )
}

struct Run {
    output: Output,
    messages: Vec<Vec<u8>>,
}

fn run(name: &str, version: &str, extra: &[&str]) -> Run {
    let packets = vec![
        packet(17, [10, 0, 0, 1], [10, 0, 0, 2], 100),
        packet(17, [10, 0, 0, 1], [10, 0, 0, 2], 60),
        packet(6, [10, 0, 0, 3], [10, 0, 0, 2], 52),
    ];
    run_with(name, |port| config(port, version), &packets, extra)
}

/// Reads `packets` with the configuration file that `config` makes for the port of the receiver.
fn run_with(
    name: &str,
    config: impl FnOnce(u16) -> String,
    packets: &[Vec<u8>],
    extra: &[&str],
) -> Run {
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let port = receiver.local_addr().unwrap().port();
    let dir = std::env::temp_dir();
    let id = std::process::id();
    let pcap_path = dir.join(format!("rsoftflowd-cache-{id}-{name}.pcap"));
    let config_path = dir.join(format!("rsoftflowd-cache-{id}-{name}.json"));
    std::fs::write(&pcap_path, pcap(packets)).unwrap();
    std::fs::write(&config_path, config(port)).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_rsoftflowd"))
        .args(["-r", pcap_path.to_str().unwrap(), "--config"])
        .arg(&config_path)
        .args(extra)
        .output()
        .expect("Failed to execute rsoftflowd");
    let _ = std::fs::remove_file(&pcap_path);
    let _ = std::fs::remove_file(&config_path);
    let mut messages = Vec::new();
    let mut buf = [0u8; 2048];
    while let Ok((len, _)) = receiver.recv_from(&mut buf) {
        messages.push(buf[..len].to_vec());
    }
    Run { output, messages }
}

/// The sets of an IPFIX message as (set id, body).
fn sets(message: &[u8]) -> Vec<(u16, &[u8])> {
    assert_eq!(BigEndian::read_u16(message), 10);
    assert_eq!(
        usize::from(BigEndian::read_u16(&message[2..])),
        message.len()
    );
    let mut sets = Vec::new();
    let mut off = 16;
    while off + 4 <= message.len() {
        let id = BigEndian::read_u16(&message[off..]);
        let len = usize::from(BigEndian::read_u16(&message[off + 2..]));
        sets.push((id, &message[off + 4..off + len]));
        off += len;
    }
    sets
}

#[test]
fn a_pcap_is_exported_with_the_template_of_the_cache_layout() {
    let run = run("ipfix", "10", &[]);
    assert!(run.output.status.success(), "{:?}", run.output);
    let text = String::from_utf8_lossy(&run.output.stdout).into_owned();
    assert!(text.contains("Packets processed: 3"), "{text}");
    assert!(text.contains("Number of active flows: 0"), "{text}");
    assert!(
        text.contains("Packets not matching the cacheLayout: 0"),
        "{text}"
    );
    assert!(text.contains("Flows expired: 2 (0 forced)"), "{text}");
    assert!(text.contains("udp (17)"), "{text}");

    let first = &run.messages[0];
    assert_eq!(
        BigEndian::read_u32(&first[12..]),
        7,
        "Observation Domain ID"
    );
    let all: Vec<_> = run.messages.iter().flat_map(|m| sets(m)).collect();
    let template = all
        .iter()
        .find(|(id, _)| *id == 2)
        .expect("a Template Set")
        .1;
    // The first Template ID of a configured Layout, 5 fields: 8, 12, 4 of length 4, 4, 1, then octets and packets.
    assert_eq!(BigEndian::read_u16(template), LAYOUT_TEMPLATE_ID);
    assert_eq!(BigEndian::read_u16(&template[2..]), 5);
    let ids: Vec<u16> = (0..5)
        .map(|i| BigEndian::read_u16(&template[4 + 4 * i..]))
        .collect();
    assert_eq!(ids, [8, 12, 4, 1, 2]);
    // Two flows: the UDP flow of 100 + 60 octets in 2 packets, and the TCP flow.
    let mut records = Vec::new();
    for (id, body) in &all {
        if *id == LAYOUT_TEMPLATE_ID {
            let record_len = 4 + 4 + 1 + 8 + 8;
            for r in body.chunks_exact(record_len) {
                records.push((
                    r[0..4].to_vec(),
                    r[8],
                    BigEndian::read_u64(&r[9..]),
                    BigEndian::read_u64(&r[17..]),
                ));
            }
        }
    }
    records.sort();
    assert_eq!(records.len(), 2, "{records:?}");
    assert_eq!(records[0], (vec![10, 0, 0, 1], 17, 160, 2));
    assert_eq!(records[1], (vec![10, 0, 0, 3], 6, 52, 1));
}

#[test]
fn a_cache_layout_with_netflow_v5_is_refused() {
    let run = run("v5", "5", &[]);
    assert_eq!(run.output.status.code(), Some(1));
    let text = String::from_utf8_lossy(&run.output.stderr).into_owned();
    assert!(text.contains("needs NetFlow v9 or IPFIX"), "{text}");
    assert!(run.messages.is_empty());
}

#[test]
fn the_options_that_the_cache_layout_replaces_are_warned_about() {
    let run = run("warn", "10", &["-b", "-T", "port"]);
    assert!(run.output.status.success(), "{:?}", run.output);
    let text = String::from_utf8_lossy(&run.output.stderr).into_owned();
    assert!(text.contains("-b is ignored with a cacheLayout"), "{text}");
    assert!(text.contains("-T is ignored with a cacheLayout"), "{text}");
    assert!(!run.messages.is_empty());
}

/// An Ethernet, IPv6 and UDP packet with `payload` octets of data.
fn packet6(src: [u8; 16], dst: [u8; 16], payload: usize) -> Vec<u8> {
    let mut p = vec![0u8; 14];
    p[12] = 0x86;
    p[13] = 0xdd;
    let mut ip = vec![0u8; 40];
    ip[0] = 0x60;
    BigEndian::write_u16(&mut ip[4..6], (8 + payload) as u16);
    ip[6] = 17;
    ip[7] = 64;
    ip[8..24].copy_from_slice(&src);
    ip[24..40].copy_from_slice(&dst);
    p.extend_from_slice(&ip);
    let mut udp = vec![0u8; 8 + payload];
    BigEndian::write_u16(&mut udp[0..2], 1234);
    BigEndian::write_u16(&mut udp[2..4], 53);
    BigEndian::write_u16(&mut udp[4..6], (8 + payload) as u16);
    p.extend_from_slice(&udp);
    p
}

/// A Layout of the IPv6 address elements, with the leaves of `cacheLayout` in `leaves`.  The export
/// is not split, so the records are what the Cache holds (the split has its own tests).
fn config_ipv6(port: u16, leaves: &str) -> String {
    format!(
        r#"{{
  "observationPoint": [{{"name": "P", "observationDomainId": 7, "selectionProcess": ["S"]}}],
  "selectionProcess": [{{"name": "S", "selector": [{{"name": "all", "selectAll": [null]}}],
     "cache": "C"}}],
  "cache": [{{"name": "C", "timeoutCache": {{"maxFlows": 100, "idleTimeout": 60,
      "cacheLayout": {{{leaves}"cacheField": [
        {{"name": "src", "ieName": "sourceIPv6Address", "isFlowKey": [null]}},
        {{"name": "dst", "ieName": "destinationIPv6Address", "isFlowKey": [null]}},
        {{"name": "octets", "ieName": "octetDeltaCount"}}]}}}},
     "exportingProcess": ["E"]}}],
  "exportingProcess": [{{"name": "E", "splitSharedInformationElements": false,
     "destination": [{{"name": "D",
     "udpExporter": {{"destinationIPAddress": "127.0.0.1", "destinationPort": {port}}}}}]}}]
}}"#
    )
}

/// The octets of the Data Records of the Template of the Layout: (source, destination, octets).
fn ipv6_records(run: &Run) -> Vec<([u8; 16], [u8; 16], u64)> {
    let mut records = Vec::new();
    for message in &run.messages {
        for (id, body) in sets(message) {
            if id == LAYOUT_TEMPLATE_ID {
                for r in body.chunks_exact(16 + 16 + 8) {
                    records.push((
                        r[..16].try_into().unwrap(),
                        r[16..32].try_into().unwrap(),
                        BigEndian::read_u64(&r[32..]),
                    ));
                }
            }
        }
    }
    records.sort();
    records
}

fn mixed_packets() -> Vec<Vec<u8>> {
    let mut v6 = [0u8; 16];
    v6[0] = 0x20;
    v6[1] = 0x01;
    v6[2] = 0x0d;
    v6[3] = 0xb8;
    let (mut a, mut b) = (v6, v6);
    a[15] = 1;
    b[15] = 2;
    vec![
        packet(17, [10, 0, 0, 1], [10, 0, 0, 2], 100),
        packet6(a, b, 10),
        packet(17, [10, 0, 0, 1], [10, 0, 0, 2], 60),
    ]
}

#[test]
fn ipv4_packets_are_measured_by_the_ipv6_address_elements_as_mapped_addresses_by_default() {
    let run = run_with(
        "map-default",
        |port| config_ipv6(port, ""),
        &mixed_packets(),
        &[],
    );
    assert!(run.output.status.success(), "{:?}", run.output);
    let text = String::from_utf8_lossy(&run.output.stdout).into_owned();
    assert!(
        text.contains("Packets not matching the cacheLayout: 0"),
        "{text}"
    );
    let records = ipv6_records(&run);
    // Two flows: the IPv6 conversation, and the IPv4 one with the mapped addresses.  The
    // conversation is bidirectional (the default), so one flow has one record for each direction
    // that was seen: here only one.
    assert_eq!(records.len(), 2, "{records:?}");
    let mapped = |last: u8| {
        let mut a = [0u8; 16];
        a[10] = 0xff;
        a[11] = 0xff;
        a[12..].copy_from_slice(&[10, 0, 0, last]);
        a
    };
    let ipv4 = records
        .iter()
        .find(|r| r.0 == mapped(1))
        .expect("a mapped record");
    assert_eq!(ipv4.1, mapped(2));
    assert_eq!(ipv4.2, 160);
}

#[test]
fn ipv6_only_is_measured_when_ipv4_map_ipv6_is_false() {
    let run = run_with(
        "map-false",
        |port| config_ipv6(port, r#""ipv4MapIPv6": false, "#),
        &mixed_packets(),
        &[],
    );
    assert!(run.output.status.success(), "{:?}", run.output);
    let text = String::from_utf8_lossy(&run.output.stdout).into_owned();
    assert!(
        text.contains("Packets not matching the cacheLayout: 2"),
        "{text}"
    );
    let records = ipv6_records(&run);
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0].0[15], 1);
}

/// An Ethernet, IPv4 and ICMP packet with the given type and code.
fn packet_icmp4(src: [u8; 4], dst: [u8; 4], icmp_type: u8, icmp_code: u8) -> Vec<u8> {
    let mut p = vec![0u8; 14];
    p[12] = 0x08;
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    BigEndian::write_u16(&mut ip[2..4], 28);
    ip[8] = 64;
    ip[9] = 1;
    ip[12..16].copy_from_slice(&src);
    ip[16..20].copy_from_slice(&dst);
    p.extend_from_slice(&ip);
    p.extend_from_slice(&[icmp_type, icmp_code, 0, 0, 0, 0, 0, 0]);
    p
}

/// A Layout with protocol, IPv4 addresses and transport ports as keys.
fn config_ports(port: u16, leaves: &str) -> String {
    format!(
        r#"{{
  "observationPoint": [{{"name": "P", "observationDomainId": 7, "selectionProcess": ["S"]}}],
  "selectionProcess": [{{"name": "S", "selector": [{{"name": "all", "selectAll": [null]}}],
     "cache": "C"}}],
  "cache": [{{"name": "C", "timeoutCache": {{"maxFlows": 100, "idleTimeout": 60,
      "cacheLayout": {{{leaves}"cacheField": [
        {{"name": "proto", "ieName": "protocolIdentifier", "isFlowKey": [null]}},
        {{"name": "src", "ieName": "sourceIPv4Address", "isFlowKey": [null]}},
        {{"name": "dst", "ieName": "destinationIPv4Address", "isFlowKey": [null]}},
        {{"name": "sport", "ieName": "sourceTransportPort", "isFlowKey": [null]}},
        {{"name": "dport", "ieName": "destinationTransportPort", "isFlowKey": [null]}},
        {{"name": "octets", "ieName": "octetDeltaCount"}}]}}}},
     "exportingProcess": ["E"]}}],
  "exportingProcess": [{{"name": "E", "splitSharedInformationElements": false,
     "destination": [{{"name": "D",
     "udpExporter": {{"destinationIPAddress": "127.0.0.1", "destinationPort": {port}}}}}]}}]
}}"#
    )
}

/// The Data Records of the Template of the Layout: (proto, src_port, dst_port, octets).
fn port_records(run: &Run) -> Vec<(u8, u16, u16, u64)> {
    let mut records = Vec::new();
    for message in &run.messages {
        for (id, body) in sets(message) {
            if id == LAYOUT_TEMPLATE_ID {
                for r in body.chunks_exact(1 + 4 + 4 + 2 + 2 + 8) {
                    records.push((
                        r[0],
                        BigEndian::read_u16(&r[9..11]),
                        BigEndian::read_u16(&r[11..13]),
                        BigEndian::read_u64(&r[13..]),
                    ));
                }
            }
        }
    }
    records.sort();
    records
}

#[test]
fn icmp_packets_are_measured_as_destination_port_by_default() {
    let packets = vec![
        packet_icmp4([10, 0, 0, 1], [10, 0, 0, 2], 8, 0),
        packet(17, [10, 0, 0, 1], [10, 0, 0, 2], 40),
    ];
    let run = run_with("icmp-default", |port| config_ports(port, ""), &packets, &[]);
    assert!(run.output.status.success(), "{:?}", run.output);
    let text = String::from_utf8_lossy(&run.output.stdout).into_owned();
    assert!(
        text.contains("Packets not matching the cacheLayout: 0"),
        "{text}"
    );
    let records = port_records(&run);
    assert_eq!(records.len(), 2, "{records:?}");
    let icmp = records.iter().find(|r| r.0 == 1).expect("an ICMP record");
    assert_eq!(icmp.1, 0);
    assert_eq!(icmp.2, 0x0800);
}

#[test]
fn icmp_packets_are_not_measured_when_icmp_as_destination_port_is_false() {
    let packets = vec![
        packet_icmp4([10, 0, 0, 1], [10, 0, 0, 2], 8, 0),
        packet(17, [10, 0, 0, 1], [10, 0, 0, 2], 40),
    ];
    let run = run_with(
        "icmp-false",
        |port| config_ports(port, r#""icmpTypeCodeAsDestinationTransportPort": false, "#),
        &packets,
        &[],
    );
    assert!(run.output.status.success(), "{:?}", run.output);
    let text = String::from_utf8_lossy(&run.output.stdout).into_owned();
    assert!(
        text.contains("Packets not matching the cacheLayout: 1"),
        "{text}"
    );
    let records = port_records(&run);
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0].0, 17);
}

fn config_direction(port: u16, direction: &str, leaves: &str) -> String {
    format!(
        r#"{{
  "observationPoint": [{{"name": "P", "observationDomainId": 7, "selectionProcess": ["S"]}}],
  "selectionProcess": [{{"name": "S", "selector": [{{"name": "all", "selectAll": [null]}}],
     "cache": "C"}}],
  "cache": [{{"name": "C", "timeoutCache": {{"maxFlows": 100, "idleTimeout": 60,
      "cacheLayout": {{"direction": "{direction}", {leaves}"cacheField": [
        {{"name": "src", "ieName": "sourceIPv4Address", "isFlowKey": [null]}},
        {{"name": "dst", "ieName": "destinationIPv4Address", "isFlowKey": [null]}},
        {{"name": "octets", "ieName": "octetDeltaCount"}}]}}}},
     "exportingProcess": ["E"]}}],
  "exportingProcess": [{{"name": "E", "splitSharedInformationElements": false,
     "destination": [{{"name": "D",
     "udpExporter": {{"destinationIPAddress": "127.0.0.1", "destinationPort": {port}}}}}]}}]
}}"#
    )
}

fn config_single_key(port: u16, direction: &str) -> String {
    format!(
        r#"{{
  "observationPoint": [{{"name": "P", "observationDomainId": 7, "selectionProcess": ["S"]}}],
  "selectionProcess": [{{"name": "S", "selector": [{{"name": "all", "selectAll": [null]}}],
     "cache": "C"}}],
  "cache": [{{"name": "C", "timeoutCache": {{"maxFlows": 100, "idleTimeout": 60,
      "cacheLayout": {{"direction": "{direction}", "cacheField": [
        {{"name": "src", "ieName": "sourceIPv4Address", "isFlowKey": [null]}},
        {{"name": "octets", "ieName": "octetDeltaCount"}}]}}}},
     "exportingProcess": ["E"]}}],
  "exportingProcess": [{{"name": "E", "splitSharedInformationElements": false,
     "destination": [{{"name": "D",
     "udpExporter": {{"destinationIPAddress": "127.0.0.1", "destinationPort": {port}}}}}]}}]
}}"#
    )
}

#[test]
fn bidirectional_layout_without_reverse_ie_exports_two_records() {
    let packets = vec![
        packet(17, [10, 0, 0, 1], [10, 0, 0, 2], 100),
        packet(17, [10, 0, 0, 2], [10, 0, 0, 1], 80),
    ];
    let run = run_with(
        "dir-bi-split",
        |port| config_direction(port, "bidirectional", ""),
        &packets,
        &[],
    );
    assert!(run.output.status.success(), "{:?}", run.output);
    let all: Vec<_> = run.messages.iter().flat_map(|m| sets(m)).collect();
    let mut records = Vec::new();
    for (id, body) in &all {
        if *id == LAYOUT_TEMPLATE_ID {
            let record_len = 4 + 4 + 8;
            for r in body.chunks_exact(record_len) {
                records.push((
                    r[0..4].to_vec(),
                    r[4..8].to_vec(),
                    BigEndian::read_u64(&r[8..]),
                ));
            }
        }
    }
    assert_eq!(records.len(), 2, "{records:?}");
}

#[test]
fn source_ipv4_address_only_is_error_in_bidirectional_mode_but_works_in_unidirectional() {
    let packets = vec![packet(17, [10, 0, 0, 1], [10, 0, 0, 2], 100)];
    let run_bi = run_with(
        "dir-bi-err",
        |port| config_single_key(port, "bidirectional"),
        &packets,
        &[],
    );
    assert_eq!(run_bi.output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&run_bi.output.stderr).into_owned();
    assert!(stderr.contains("needs destinationIPv4Address"), "{stderr}");

    let run_uni = run_with(
        "dir-uni-ok",
        |port| config_single_key(port, "unidirectional"),
        &packets,
        &[],
    );
    assert!(run_uni.output.status.success(), "{:?}", run_uni.output);
}

/// A Layout of IPv4 with the ports and the protocol as keys; `exporting` has the leaves of the
/// Exporting Process.
fn config_with_ports(port: u16, exporting: &str) -> String {
    format!(
        r#"{{
  "observationPoint": [{{"name": "P", "observationDomainId": 7, "selectionProcess": ["S"]}}],
  "selectionProcess": [{{"name": "S", "selector": [{{"name": "all", "selectAll": [null]}}],
     "cache": "C"}}],
  "cache": [{{"name": "C", "timeoutCache": {{"maxFlows": 100, "idleTimeout": 60,
      "cacheLayout": {{"cacheField": [
        {{"name": "src", "ieName": "sourceIPv4Address", "isFlowKey": [null]}},
        {{"name": "dst", "ieName": "destinationIPv4Address", "isFlowKey": [null]}},
        {{"name": "sport", "ieName": "sourceTransportPort", "isFlowKey": [null]}},
        {{"name": "dport", "ieName": "destinationTransportPort", "isFlowKey": [null]}},
        {{"name": "proto", "ieName": "protocolIdentifier", "isFlowKey": [null]}},
        {{"name": "octets", "ieName": "octetDeltaCount"}}]}}}},
     "exportingProcess": ["E"]}}],
  "exportingProcess": [{{"name": "E", {exporting}
     "destination": [{{"name": "D",
     "udpExporter": {{"destinationIPAddress": "127.0.0.1", "destinationPort": {port}}}}}]}}]
}}"#
    )
}

/// The Template IDs of the Template Set, and the IDs of the Data Sets, of the messages.
fn template_and_data_ids(run: &Run) -> (Vec<u16>, Vec<u16>) {
    let (mut templates, mut data) = (Vec::new(), Vec::new());
    for message in &run.messages {
        for (id, body) in sets(message) {
            if id == 2 {
                let mut at = 0;
                while at + 4 <= body.len() {
                    templates.push(BigEndian::read_u16(&body[at..]));
                    at += 4 + 4 * usize::from(BigEndian::read_u16(&body[at + 2..]));
                }
            } else if id >= 512 {
                data.push(id);
            }
        }
    }
    data.sort();
    (templates, data)
}

fn udp_and_icmp_packets() -> Vec<Vec<u8>> {
    vec![
        packet(17, [10, 0, 0, 1], [10, 0, 0, 2], 100),
        packet(1, [10, 0, 0, 1], [10, 0, 0, 2], 60),
    ]
}

#[test]
fn icmp_flows_have_their_own_template_by_default() {
    let run = run_with(
        "split-default",
        |port| config_with_ports(port, ""),
        &udp_and_icmp_packets(),
        &[],
    );
    assert!(run.output.status.success(), "{:?}", run.output);
    let (templates, data) = template_and_data_ids(&run);
    // IPv4 and ICMP (of IPv4): the IPv6 ones are not in a Layout that has no IPv6 flows.
    assert_eq!(templates, [512, 513]);
    assert_eq!(data, [512, 513]);
}

#[test]
fn the_split_is_off_with_split_shared_information_elements_false() {
    let run = run_with(
        "split-off",
        |port| config_with_ports(port, r#""splitSharedInformationElements": false,"#),
        &udp_and_icmp_packets(),
        &[],
    );
    assert!(run.output.status.success(), "{:?}", run.output);
    let (templates, data) = template_and_data_ids(&run);
    assert_eq!(templates, [512]);
    assert_eq!(data, [512]);
}
