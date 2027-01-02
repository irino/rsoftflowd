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

/// Runs one immediateCache with the `fields` and a hash Selector with `digest`, and returns
/// the output and the messages that were sent.
fn report(name: &str, fields: &str, digest: bool) -> (std::process::Output, Vec<u8>) {
    report_of(pcap(), name, fields, digest)
}

/// `report()` with the packets of `file`.
fn report_of(
    mut file: Vec<u8>,
    name: &str,
    fields: &str,
    digest: bool,
) -> (std::process::Output, Vec<u8>) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let port = socket.local_addr().unwrap().port();
    let base = std::env::temp_dir().join(format!("rsoftflowd-{name}-{}", std::process::id()));
    let (pcap_path, config_path) = (base.with_extension("pcap"), base.with_extension("json"));
    // The frames have 6 octets of padding, which is not a part of the IP packet.
    let mut at = 24;
    while at < file.len() {
        file[at + 8] += 6;
        file[at + 12] += 6;
        let end = at + 16 + usize::from(file[at + 8]);
        file.splice(end - 6..end - 6, [0xee; 6]);
        at = end;
    }
    std::fs::write(&pcap_path, file).unwrap();
    let config = format!(
        r#"{{
  "observationPoint": [{{"name": "P", "observationDomainId": 1, "selectionProcess": ["S"],
     "offlineFile": "{}"}}],
  "selectionProcess": [{{"name": "S", "cache": "C", "selector": [{{"name": "h",
     "filterHash": {{"ipPayloadSize": 8, "digestOutput": {digest},
       "selectedRange": [{{"name": "r", "min": 0}}]}}}}]}}],
  "cache": [{{"name": "C", "immediateCache": {{"cacheLayout": {{"cacheField": [{fields}]}}}},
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
    let mut messages = Vec::new();
    let mut buf = [0u8; 2048];
    while let Ok((length, _)) = socket.recv_from(&mut buf) {
        messages.extend_from_slice(&buf[..length]);
    }
    (out, messages)
}

fn contains(messages: &[u8], record: &[u8]) -> bool {
    messages.windows(record.len()).any(|w| w == record)
}

#[test]
fn a_packet_report_has_the_sequence_the_size_and_the_sections() {
    let fields = r#"{"name": "i", "ieName": "selectionSequenceId"},
        {"name": "z", "ieName": "dataLinkFrameSize"},
        {"name": "f", "ieName": "dataLinkFrameSection", "ieLength": 14},
        {"name": "h", "ieName": "ipHeaderPacketSection"},
        {"name": "p", "ieName": "ipPayloadPacketSection", "ieLength": 2}"#;
    let (out, messages) = report("sections", fields, false);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(!String::from_utf8_lossy(&out.stderr).contains("not PSAMP Packet Reports"));
    // selectionSequenceId 1, a frame of 48 octets, the Ethernet header, the 28 octets of the
    // IP packet without the padding, and 2 octets of its payload.
    let mut record = vec![0, 0, 0, 0, 0, 0, 0, 1, 0, 48, 14];
    record.extend_from_slice(&[2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0, 28]);
    record.extend_from_slice(&[0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0]);
    record.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2, 4, 0, 0, 53, 0, 8, 0, 0]);
    record.extend_from_slice(&[2, 4, 0]);
    assert!(contains(&messages, &record), "{messages:02x?}");
}

#[test]
fn a_section_is_cut_to_the_message_and_the_record_is_kept() {
    let fields = r#"{"name": "i", "ieName": "selectionSequenceId"},
        {"name": "f", "ieName": "dataLinkFrameSection", "ieLength": 1518}"#;
    let (out, _) = report("jumbo", fields, false);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("Flows exported: 2 (2 records)"), "{text}");
}

#[test]
fn a_packet_report_has_the_digest_of_the_hash_selector() {
    let fields = r#"{"name": "i", "ieName": "selectionSequenceId", "ieLength": 1},
        {"name": "d", "ieName": "digestHashValue"}"#;
    let (out, messages) = report("digest", fields, true);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    // The two packets are equal, so that their reports are: 1 and a 32 bit BOB hash in 8
    // octets.
    let found = messages.windows(18).any(|w| {
        let (a, b) = w.split_at(9);
        a == b && a[..5] == [1, 0, 0, 0, 0] && a[5..] != [0, 0, 0, 0]
    });
    assert!(found, "{messages:02x?}");
}

#[test]
fn digests_and_digest_fields_have_to_agree() {
    let address = r#"{"name": "s", "ieName": "sourceIPv4Address"}"#;
    let (out, _) = report("no-field", address, true);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("digestHashValue"));
}

#[test]
fn the_selection_sequence_and_the_selectors_are_reported_before_the_packet_reports() {
    let fields = r#"{"name": "i", "ieName": "selectionSequenceId"}"#;
    let (out, messages) = report("interpretation", fields, false);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    // Selection Sequence 1 is Selector 1 at Observation Point 1.
    let mut sequence = vec![1, 1, 0, 28];
    for value in [1u64, 1, 1] {
        sequence.extend_from_slice(&value.to_be_bytes());
    }
    // Selector 1 is BOB (6) of 8 octets from offset 0, which selects all its 32 bit output,
    // without digestOutput (false is 2).
    let mut selector = vec![1, 3, 0, 40];
    selector.extend_from_slice(&1u64.to_be_bytes());
    selector.extend_from_slice(&6u16.to_be_bytes());
    for value in [0, 8, 0, u32::MAX, 0, u32::MAX] {
        selector.extend_from_slice(&value.to_be_bytes());
    }
    selector.extend_from_slice(&[2, 0]);
    // The statistics at the end: 2 packets observed, 2 selected.
    let mut statistics = vec![1, 2, 0, 28];
    for value in [1u64, 2, 2] {
        statistics.extend_from_slice(&value.to_be_bytes());
    }
    assert!(contains(&messages, &statistics), "{messages:02x?}");
    let place = |record: &[u8]| messages.windows(record.len()).position(|w| w == record);
    // The Packet Report: Data Set 512 with the selectionSequenceId.
    let packet_report = place(&[2, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 1]);
    for record in [&sequence, &selector] {
        assert!(place(record).is_some(), "{messages:02x?}");
        assert!(place(record) < packet_report, "{messages:02x?}");
    }
}

/// `pcap()` with two MPLS labels before each IP packet.
fn mpls_pcap() -> Vec<u8> {
    let mut file = pcap();
    let mut at = 24;
    while at < file.len() {
        file[at + 8] += 8;
        file[at + 12] += 8;
        file[at + 16 + 12..at + 16 + 14].copy_from_slice(&[0x88, 0x47]);
        file.splice(at + 30..at + 30, [0, 1, 0, 64, 0, 2, 1, 64]);
        at += 16 + usize::from(file[at + 8]);
    }
    file
}

#[test]
fn a_packet_report_has_the_mpls_label_stack_and_what_is_below_it() {
    let fields = r#"{"name": "i", "ieName": "selectionSequenceId"},
        {"name": "s", "ieName": "mplsLabelStackSection", "ieLength": 10},
        {"name": "p", "ieName": "mplsPayloadPacketSection", "ieLength": 100}"#;
    let (out, messages) = report_of(mpls_pcap(), "mpls", fields, false);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    // The labels and 2 octets below them, then the 28 octets of the IP packet without the
    // padding of the frame.
    let mut record = vec![
        0, 0, 0, 0, 0, 0, 0, 1, 10, 0, 1, 0, 64, 0, 2, 1, 64, 0x45, 0, 28,
    ];
    record.extend_from_slice(&[0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0]);
    record.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2, 4, 0, 0, 53, 0, 8, 0, 0]);
    assert!(contains(&messages, &record), "{messages:02x?}");

    // Without labels both are empty.
    let (out, messages) = report("no-mpls", fields, false);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(
        contains(&messages, &[0, 0, 0, 0, 0, 0, 0, 1, 0, 0]),
        "{messages:02x?}"
    );
}
