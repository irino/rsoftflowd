// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! `immediateCache`: one record for each packet.

use std::net::UdpSocket;
use std::process::Command;
use std::time::Duration;

/// A pcap file of two equal IPv4/UDP packets, one second apart.
fn pcap() -> Vec<u8> {
    let mut frame = vec![0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x08, 0x00];
    frame.extend_from_slice(&[0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0]);
    frame.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
    frame.extend_from_slice(&[0x04, 0, 0x00, 0x35, 0, 8, 0, 0]);
    let mut file = Vec::new();
    for word in [0xa1b2_c3d4u32, 0x0004_0002, 0, 0, 65535, 1] {
        file.extend_from_slice(&word.to_le_bytes());
    }
    let length = frame.len() as u32;
    for at in 0..2 {
        for word in [1_700_000_000 + at, 0, length, length] {
            file.extend_from_slice(&word.to_le_bytes());
        }
        file.extend_from_slice(&frame);
    }
    file
}

#[test]
fn each_packet_is_one_record_of_the_configured_fields() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let port = socket.local_addr().unwrap().port();
    let base = std::env::temp_dir().join(format!("rsoftflowd-immediate-{}", std::process::id()));
    let (pcap_path, config_path) = (base.with_extension("pcap"), base.with_extension("json"));
    std::fs::write(&pcap_path, pcap()).unwrap();
    let config = format!(
        r#"{{
  "observationPoint": [{{"name": "P", "observationDomainId": 1, "selectionProcess": ["S"],
     "offlineFile": "{}"}}],
  "selectionProcess": [{{"name": "S", "cache": "C",
     "selector": [{{"name": "all", "selectAll": [null]}}]}}],
  "cache": [{{"name": "C", "immediateCache": {{"cacheLayout": {{"cacheField": [
       {{"name": "s", "ieName": "sourceIPv4Address"}},
       {{"name": "p", "ieName": "destinationTransportPort"}},
       {{"name": "t", "ieName": "observationTimeSeconds"}}]}}}},
     "exportingProcess": ["E"]}}],
  "exportingProcess": [{{"name": "E", "destination": [{{"name": "D", "udpExporter":
     {{"destinationIPAddress": "127.0.0.1", "destinationPort": {port}}}}}]}}]
}}"#,
        pcap_path.display()
    );
    std::fs::write(&config_path, config).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_rsoftflowd"))
        .arg("--config")
        .arg(&config_path)
        .output()
        .expect("Failed to execute rsoftflowd");
    let _ = std::fs::remove_file(&pcap_path);
    let _ = std::fs::remove_file(&config_path);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("Flows exported: 2 (2 records)"), "{text}");

    let mut messages = Vec::new();
    let mut buf = [0u8; 2048];
    socket
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    while let Ok((length, _)) = socket.recv_from(&mut buf) {
        messages.extend_from_slice(&buf[..length]);
    }
    // The records of the two packets: address, port and time of each.
    for seconds in [1_700_000_000u32, 1_700_000_001] {
        let mut record = vec![10, 0, 0, 1, 0, 53];
        record.extend_from_slice(&seconds.to_be_bytes());
        assert!(
            messages.windows(record.len()).any(|w| w == record),
            "{messages:02x?}"
        );
    }
}
