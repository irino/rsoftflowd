// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! A Cache with a `cacheLayout` in the file of `--config` makes the flows and the Template of
//! the file, and not those of the command line.  A pcap file is read and the IPFIX messages that
//! arrive at a UDP socket are decoded.

use std::net::UdpSocket;
use std::process::{Command, Output};
use std::time::Duration;

use byteorder::{BigEndian, ByteOrder};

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
  "exportingProcess": [{{"name": "E", "destination": [{{"name": "D",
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
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let port = receiver.local_addr().unwrap().port();
    let dir = std::env::temp_dir();
    let id = std::process::id();
    let pcap_path = dir.join(format!("rsoftflowd-cache-{id}-{name}.pcap"));
    let config_path = dir.join(format!("rsoftflowd-cache-{id}-{name}.json"));
    let packets = vec![
        packet(17, [10, 0, 0, 1], [10, 0, 0, 2], 100),
        packet(17, [10, 0, 0, 1], [10, 0, 0, 2], 60),
        packet(6, [10, 0, 0, 3], [10, 0, 0, 2], 52),
    ];
    std::fs::write(&pcap_path, pcap(&packets)).unwrap();
    std::fs::write(&config_path, config(port, version)).unwrap();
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
    // Template ID 256, 5 fields: 8, 12, 4 of length 4, 4, 1, then octets and packets.
    assert_eq!(BigEndian::read_u16(template), 256);
    assert_eq!(BigEndian::read_u16(&template[2..]), 5);
    let ids: Vec<u16> = (0..5)
        .map(|i| BigEndian::read_u16(&template[4 + 4 * i..]))
        .collect();
    assert_eq!(ids, [8, 12, 4, 1, 2]);
    // Two flows: the UDP flow of 100 + 60 octets in 2 packets, and the TCP flow.
    let mut records = Vec::new();
    for (id, body) in &all {
        if *id == 256 {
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
