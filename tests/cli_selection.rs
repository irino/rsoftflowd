// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The Selection Process of `--config` in the packet loop.

use std::process::{Command, Output};

/// Ten UDP packets to the port 53 and 80 in turn, the first to the port 53.
fn pcap() -> Vec<u8> {
    let mut out = Vec::new();
    for word in [0xa1b2_c3d4_u32, 0x0004_0002, 0, 0, 65535, 1] {
        out.extend(word.to_le_bytes());
    }
    for i in 0..10_u32 {
        let port: u16 = if i % 2 == 0 { 53 } else { 80 };
        let mut packet = vec![2, 2, 2, 2, 2, 2, 4, 4, 4, 4, 4, 4, 0x08, 0x00];
        packet.extend([0x45, 0, 0, 28, 0, 1, 0, 0, 64, 17, 0, 0]);
        packet.extend([10, 0, 0, 1, 10, 0, 0, 2, 0x03, 0xe8]);
        packet.extend(port.to_be_bytes());
        packet.extend([0, 8, 0, 0]);
        let len = packet.len() as u32;
        for word in [1000 + i, 0, len, len] {
            out.extend(word.to_le_bytes());
        }
        out.extend(packet);
    }
    out
}

/// A configuration with one Selection Process for each of `ports`, which selects that port.  The Observation
/// Point refers to the first `referred` of them.
fn config(ports: &[u16], referred: usize) -> String {
    let processes: Vec<String> = ports
        .iter()
        .map(|port| {
            format!(
                r#"{{"name": "P{port}", "cache": "C", "selector": [{{"name": "S",
                "filterMatch": {{"ieName": "destinationTransportPort", "value": "{port}"}}}}]}}"#
            )
        })
        .collect();
    let names: Vec<String> = ports[..referred]
        .iter()
        .map(|port| format!("\"P{port}\""))
        .collect();
    format!(
        r#"{{
  "observationPoint": [{{"name": "o", "observationDomainId": 1, "selectionProcess": [{}]}}],
  "selectionProcess": [{}],
  "cache": [{{"name": "C", "timeoutCache": {{"cacheLayout": {{"cacheField": [
    {{"name": "F", "ieName": "octetDeltaCount"}}]}}}}, "exportingProcess": ["E"]}}],
  "exportingProcess": [{{"name": "E", "destination": [{{"name": "D", "udpExporter":
    {{"destinationIPAddress": "127.0.0.1", "destinationPort": 2055}}}}]}}]
}}"#,
        names.join(", "),
        processes.join(", ")
    )
}

/// Runs rsoftflowd on the packets of [`pcap`] with the configuration of `ports`.
fn run(name: &str, ports: &[u16], referred: usize, options: &[&str]) -> Output {
    let base = std::env::temp_dir().join(format!(
        "rsoftflowd-cli-selection-{}-{name}",
        std::process::id()
    ));
    let pcap_path = base.with_extension("pcap");
    let config_path = base.with_extension("json");
    std::fs::write(&pcap_path, pcap()).unwrap();
    std::fs::write(&config_path, config(ports, referred)).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_rsoftflowd"))
        .arg("-r")
        .arg(&pcap_path)
        .args(["-n", "127.0.0.1:2055", "--config"])
        .arg(&config_path)
        .args(options)
        .output()
        .expect("Failed to execute rsoftflowd");
    let _ = std::fs::remove_file(&pcap_path);
    let _ = std::fs::remove_file(&config_path);
    out
}

fn assert_counts(out: &Output, lines: &[&str]) {
    let text = String::from_utf8_lossy(&out.stdout);
    for line in lines {
        assert!(text.lines().any(|l| l == *line), "{line}: {text}");
    }
}

#[test]
fn the_packets_that_are_not_selected_are_counted() {
    let out = run("counted", &[53], 1, &[]);
    assert_counts(&out, &["Packets processed: 5", "Packets not selected: 5"]);
}

#[test]
fn packet_sampling_applies_to_the_selected_packets() {
    let out = run("sampling", &[53], 1, &["-s", "2"]);
    // Of the 5 selected packets, -s 2 takes the first, the third and the fifth.
    assert_counts(
        &out,
        &[
            "Packets processed: 3",
            "Packets non-sampled: 2",
            "Packets not selected: 5",
        ],
    );
}

#[test]
fn a_second_selection_process_of_the_observation_point_is_refused() {
    let out = run("two", &[53, 80], 2, &[]);
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&out.stderr);
    let line = "  selectionProcess of the observationPoint: 2 given, exactly 1 is supported";
    assert!(text.lines().any(|l| l == line), "{text}");
}

#[test]
fn a_selection_process_that_nothing_refers_to_is_not_used() {
    let out = run("unused", &[53, 80], 1, &[]);
    assert_counts(&out, &["Packets processed: 5", "Packets not selected: 5"]);
    let text = String::from_utf8_lossy(&out.stderr);
    let line = "rsoftflowd: warning: selectionProcess \"P80\" is not used";
    assert!(text.lines().any(|l| l == line), "{text}");
}

#[test]
fn the_interface_of_the_file_overrides_the_read_option() {
    let base = std::env::temp_dir().join(format!(
        "rsoftflowd-cli-selection-{}-override",
        std::process::id()
    ));
    let config_path = base.with_extension("json");
    let text = config(&[53], 1).replace(
        "\"observationDomainId\": 1,",
        "\"observationDomainId\": 1, \"ifName\": [\"no-such-if0\"],",
    );
    std::fs::write(&config_path, text).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_rsoftflowd"))
        .args(["-r", "no-such-file", "-n", "127.0.0.1:2055", "--config"])
        .arg(&config_path)
        .output()
        .expect("Failed to execute rsoftflowd");
    let _ = std::fs::remove_file(&config_path);
    let text = String::from_utf8_lossy(&out.stderr);
    let line = "rsoftflowd: warning: the configuration file overrides -r";
    assert!(text.lines().any(|l| l == line), "{text}");
    assert_eq!(out.status.code(), Some(1), "{text}");
}

#[test]
fn the_observation_domain_id_of_the_file_is_exported() {
    let collector = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    collector
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let port = collector.local_addr().unwrap().port();
    let base = std::env::temp_dir().join(format!(
        "rsoftflowd-cli-selection-{}-domain",
        std::process::id()
    ));
    let pcap_path = base.with_extension("pcap");
    let config_path = base.with_extension("json");
    let text = config(&[53], 1)
        .replace(
            "\"observationDomainId\": 1,",
            "\"observationDomainId\": 77,",
        )
        .replace("2055", &port.to_string());
    std::fs::write(&pcap_path, pcap()).unwrap();
    std::fs::write(&config_path, text).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_rsoftflowd"))
        .arg("-r")
        .arg(&pcap_path)
        .arg("--config")
        .arg(&config_path)
        .output()
        .expect("Failed to execute rsoftflowd");
    let _ = std::fs::remove_file(&pcap_path);
    let _ = std::fs::remove_file(&config_path);
    let mut buffer = [0u8; 2048];
    let length = collector
        .recv(&mut buffer)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stderr)));
    assert!(length >= 16);
    // IPFIX (version 10), which is the default of the model, and the domain 77.
    assert_eq!(buffer[..2], [0, 10]);
    assert_eq!(buffer[12..16], 77_u32.to_be_bytes());
}
