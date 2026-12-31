// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! Several Observation Points: Selection Sequences, Observation Domains and inputs.

use std::net::UdpSocket;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::Duration;

/// A pcap file of `count` packets of one UDP flow, one a second from `start`.
fn pcap(start: u32, count: u32) -> Vec<u8> {
    let mut frame = vec![0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x08, 0x00];
    frame.extend_from_slice(&[0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0]);
    frame.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
    frame.extend_from_slice(&[0x04, 0, 0x00, 0x35, 0, 8, 0, 0]);
    let mut file = Vec::new();
    for word in [0xa1b2_c3d4u32, 0x0004_0002, 0, 0, 65535, 1] {
        file.extend_from_slice(&word.to_le_bytes());
    }
    let length = frame.len() as u32;
    for at in 0..count {
        for word in [start + at, 0, length, length] {
            file.extend_from_slice(&word.to_le_bytes());
        }
        file.extend_from_slice(&frame);
    }
    file
}

fn temp(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "rsoftflowd-observation-{}-{name}",
        std::process::id()
    ))
}

/// Runs rsoftflowd with two Observation Points of the domains `domains`, each with its own file
/// of 3 packets, which both refer to one Selection Process with `selector`.
fn run(name: &str, domains: [u32; 2], selector: &str, port: u16) -> Output {
    let files = [
        temp(&format!("{name}-a.pcap")),
        temp(&format!("{name}-b.pcap")),
    ];
    std::fs::write(&files[0], pcap(1_700_000_000, 3)).unwrap();
    std::fs::write(&files[1], pcap(1_700_000_001, 3)).unwrap();
    let point = |i: usize| {
        format!(
            r#"{{"name": "P{i}", "observationDomainId": {}, "offlineFile": "{}",
                "selectionProcess": ["S"]}}"#,
            domains[i],
            files[i].display()
        )
    };
    let config = format!(
        r#"{{
  "observationPoint": [{}, {}],
  "selectionProcess": [{{"name": "S", "cache": "C",
     "selector": [{{"name": "s", {selector}}}]}}],
  "cache": [{{"name": "C", "timeoutCache": {{"cacheLayout": {{"direction": "unidirectional",
     "cacheField": [{{"name": "a", "ieName": "sourceIPv4Address", "isFlowKey": [null]}},
                    {{"name": "o", "ieName": "octetDeltaCount"}}]}}}},
     "exportingProcess": ["E"]}}],
  "exportingProcess": [{{"name": "E", "destination": [{{"name": "D", "udpExporter":
     {{"destinationIPAddress": "127.0.0.1", "destinationPort": {port}}}}}]}}]
}}"#,
        point(0),
        point(1)
    );
    let config_path = temp(&format!("{name}.json"));
    std::fs::write(&config_path, config).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_rsoftflowd"))
        .arg("--config")
        .arg(&config_path)
        .output()
        .expect("Failed to execute rsoftflowd");
    for path in files.iter().chain([&config_path]) {
        let _ = std::fs::remove_file(path);
    }
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    out
}

fn collector() -> (UdpSocket, u16) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let port = socket.local_addr().unwrap().port();
    (socket, port)
}

/// The Observation Domain ID in the header of the next IPFIX message.
fn domain_of_next(socket: &UdpSocket) -> u32 {
    let mut buf = [0u8; 2048];
    socket.recv_from(&mut buf).unwrap();
    assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), 10);
    u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]])
}

fn count(out: &Output, line: &str) -> usize {
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| *l == line)
        .count()
}

const ALL: &str = r#""selectAll": [null]"#;

#[test]
fn packets_of_different_observation_domains_are_never_in_one_flow() {
    let (socket, port) = collector();
    let out = run("domains", [7, 8], ALL, port);
    assert_eq!(count(&out, "Cache \"C\" (Observation Domain 7):"), 1);
    assert_eq!(count(&out, "Cache \"C\" (Observation Domain 8):"), 1);
    assert_eq!(count(&out, "Packets processed: 3"), 2, "{out:?}");
    let mut domains = [domain_of_next(&socket), domain_of_next(&socket)];
    domains.sort_unstable();
    assert_eq!(domains, [7, 8]);
}

#[test]
fn observation_points_of_one_domain_share_the_flow_table() {
    let (socket, port) = collector();
    let out = run("one-domain", [7, 7], ALL, port);
    assert_eq!(count(&out, "Packets processed: 6"), 1, "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("Flows exported: 1 "), "{text}");
    assert_eq!(domain_of_next(&socket), 7);
}

#[test]
fn each_observation_point_has_its_own_selection_sequence() {
    let (_socket, port) = collector();
    // One packet of every 3 is left out after one is taken.  With one Selector for both
    // Observation Points 2 of the 6 packets would be selected from the merged stream; each
    // Selection Sequence selects the first of its 3 packets.
    let out = run(
        "sequences",
        [7, 7],
        r#""sampCountBased": {"packetInterval": 1, "packetSpace": 2}"#,
        port,
    );
    assert_eq!(count(&out, "Packets processed: 2"), 1, "{out:?}");
    assert_eq!(count(&out, "Packets not selected: 4"), 1, "{out:?}");
}
