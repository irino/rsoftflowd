// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! `--config` reads and checks a goflowd configuration file.  It is not in the C version, and the
//! settings in the file other than the Selection Process are not used yet.

#[path = "common/zmtp.rs"]
mod zmtp;

use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static CONFIG_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

const GOOD: &str = r#"{
  "observationPoint": [
    {"name": "pcap", "observationDomainId": 1, "direction": "both", "selectionProcess": ["All"]}
  ],
  "selectionProcess": [
    {"name": "All", "selector": [{"name": "Select all", "selectAll": [null]}],
     "cache": "Flow cache"}
  ],
  "cache": [
    {"name": "Flow cache",
     "timeoutCache": {"activeTimeout": 5000, "idleTimeout": 10000,
      "cacheLayout": {"cacheField": [{"name": "F", "ieName": "octetDeltaCount"}]}},
     "exportingProcess": ["Exporter"]}
  ],
  "exportingProcess": [
    {"name": "Exporter",
     "destination": [{"name": "Collector",
       "udpExporter": {"destinationIPAddress": "127.0.0.1", "destinationPort": 2055}}]}
  ]
}"#;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rsoftflowd"))
        .args(args)
        .output()
        .expect("Failed to execute rsoftflowd")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// A configuration file in the temporary directory; it is removed with the value.
struct ConfigFile(std::path::PathBuf);

impl ConfigFile {
    fn new(name: &str, text: &str) -> Self {
        let count = CONFIG_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rsoftflowd-cli-config-{}-{count}-{name}.json",
            std::process::id()
        ));
        std::fs::write(&path, text).unwrap();
        ConfigFile(path)
    }

    fn path(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
}

impl Drop for ConfigFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn a_valid_file_is_accepted_and_the_other_options_are_still_checked() {
    let file = ConfigFile::new("good", GOOD);
    let path = file.path();
    // The configuration passes; then the checks of the other options run, as without --config.
    let out = run(&["--config", &path, "-m", "0"]);
    assert_eq!(out.status.code(), Some(1));
    let text = stderr(&out);
    assert!(text.starts_with("Invalid maximum flows\n"), "{text}");
    assert!(!text.contains("configuration file"), "{text}");
}

#[test]
fn the_value_can_be_given_with_an_equals_sign() {
    let file = ConfigFile::new("equals", GOOD);
    let path = file.path();
    let out = run(&[&format!("--config={path}"), "-m", "0"]);
    assert!(stderr(&out).starts_with("Invalid maximum flows\n"));
}

#[test]
fn a_file_that_is_not_json_is_refused() {
    let file = ConfigFile::new("json", "{");
    let path = file.path();
    let out = run(&["--config", &path]);
    assert_eq!(out.status.code(), Some(1));
    let text = stderr(&out);
    assert!(
        text.starts_with(&format!(
            "rsoftflowd: invalid configuration file {path}: invalid JSON"
        )),
        "{text}"
    );
}

#[test]
fn a_file_that_breaks_the_model_is_refused_with_every_violation() {
    let bad = GOOD.replacen("\"observationDomainId\": 1, ", "", 1);
    let file = ConfigFile::new("model", &bad);
    let path = file.path();
    let out = run(&["--config", &path]);
    assert_eq!(out.status.code(), Some(1));
    let text = stderr(&out);
    assert!(text.contains("invalid configuration file"), "{text}");
    assert!(text.contains("constraint violation"), "{text}");
}

#[test]
fn a_file_that_cannot_be_read_is_refused() {
    let out = run(&["--config", "/nonexistent/rsoftflowd-config.json"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).starts_with(
            "rsoftflowd: cannot read the configuration file /nonexistent/rsoftflowd-config.json: "
        ),
        "{}",
        stderr(&out)
    );
}

#[test]
fn the_usage_of_c_is_the_same() {
    // The usage text is the text of the C version, so --config is in the manual page only.
    let out = run(&["-h"]);
    assert!(!stderr(&out).contains("--config"));
}

#[test]
fn control_socket_keeps_its_names_and_the_short_forms_that_fit_both_are_ambiguous() {
    // -c is the control socket, as in C; --config does not take it.
    let out = run(&["-c", "none", "-m", "0"]);
    assert!(stderr(&out).starts_with("Invalid maximum flows\n"));
    // --cont and longer forms still find --control-socket.
    let out = run(&["--cont", "none", "-m", "0"]);
    assert!(
        stderr(&out).starts_with("Invalid maximum flows\n"),
        "{}",
        stderr(&out)
    );
    // --c, --co and --con fit both --control-socket and --config: refused, as getopt_long() does.
    for short in ["--c", "--co", "--con"] {
        let out = run(&[short, "none", "-m", "0"]);
        assert_eq!(out.status.code(), Some(1));
        let text = stderr(&out);
        let head = format!("rsoftflowd: option '{short}' is ambiguous; possibilities: ");
        assert!(text.contains(&head), "{text}");
        assert!(
            text.contains("'--config'") && text.contains("'--control-socket'"),
            "{text}"
        );
        assert!(text.contains("Invalid commandline option.\n"), "{text}");
    }
    // The full names work.
    let out = run(&["--control-socket", "none", "-m", "0"]);
    assert!(stderr(&out).starts_with("Invalid maximum flows\n"));
}

/// GOOD with the selector `{"name": "Select all", "selectAll": [null]}` replaced.
fn good_with_selector(selector: &str) -> String {
    let old = r#"{"name": "Select all", "selectAll": [null]}"#;
    assert!(GOOD.contains(old));
    GOOD.replacen(old, selector, 1)
}

#[test]
fn the_selectors_that_are_implemented_are_accepted() {
    let selectors = r#"{"name": "N", "sampCountBased": {"packetInterval": 1, "packetSpace": 3}},
        {"name": "T", "sampTimeBased": {"timeInterval": 1000, "timeSpace": 1000}},
        {"name": "R", "sampRandOutOfN": {"size": 1, "population": 4}},
        {"name": "P", "sampUniProb": {"probability": 0.5}},
        {"name": "M", "filterMatch": {"ieName": "protocolIdentifier", "value": "6"}},
        {"name": "H", "filterHash": {"selectedRange": [{"name": "r", "min": 0, "max": 9}]}}"#;
    let file = ConfigFile::new("implemented", &good_with_selector(selectors));
    let out = run(&["--config", &file.path(), "-m", "0"]);
    assert!(
        stderr(&out).starts_with("Invalid maximum flows\n"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn invalid_selector_configurations_are_refused() {
    let bad_selectors = [
        r#"{"name": "M", "filterMatch": {"ieName": "protocolIdentifier", "ieEnterpriseNumber": 1, "value": "6"}}"#,
        r#"{"name": "H", "filterHash": {"hashFunction": "ietf-ipfix-psamp:CRC", "selectedRange": [{"name": "r", "min": 0, "max": 9}]}}"#,
        r#"{"name": "H", "filterHash": {"digestOutput": true, "selectedRange": [{"name": "r", "min": 0, "max": 9}]}}"#,
        r#"{"name": "H", "filterHash": {"selectedRange": [{"name": "r", "min": 10, "max": 5}]}}"#,
    ];
    for sel in bad_selectors {
        let file = ConfigFile::new("bad_sel", &good_with_selector(sel));
        let out = run(&["--config", &file.path()]);
        assert_eq!(out.status.code(), Some(1));
        let text = stderr(&out);
        assert!(text.contains("cannot use the configuration file"), "{text}");
    }
}

/// The text that `--config` writes for a `filterMatch` with these parameters, or `None` when the
/// file is accepted.
fn refusal_of_filter_match(parameters: &str) -> Option<String> {
    let selector = format!(r#"{{"name": "M", "filterMatch": {{{parameters}}}}}"#);
    let file = ConfigFile::new("filter_match", &good_with_selector(&selector));
    let out = run(&["--config", &file.path(), "-m", "0"]);
    let text = stderr(&out);
    if text.starts_with("Invalid maximum flows\n") {
        None
    } else {
        assert_eq!(out.status.code(), Some(1), "{text}");
        Some(text)
    }
}

#[test]
fn filter_match_takes_the_name_or_the_id_of_the_information_element() {
    for parameters in [
        r#""ieName": "protocolIdentifier", "value": "6""#,
        r#""ieId": 4, "value": "6""#,
        r#""ieName": "protocolIdentifier", "value": "TCP""#,
        r#""ieName": "protocolIdentifier", "value": "ipv6-icmp""#,
        r#""ieName": "protocolIdentifier", "value": "+6""#,
        r#""ieName": "ipClassOfService", "value": "184""#,
        r#""ieId": 55, "value": "184""#,
        r#""ieName": "ipDiffServCodePoint", "value": "46""#,
        r#""ieName": "ipPrecedence", "value": "5""#,
        r#""ieName": "flowLabelIPv6", "value": "703710""#,
        r#""ieId": 54, "value": "4660""#,
        r#""ieName": "ipVersion", "value": "6""#,
        r#""ieName": "nextHeaderIPv6", "value": "UDP""#,
        r#""ieName": "icmpTypeIPv4", "value": "8""#,
        r#""ieName": "icmpTypeCodeIPv4", "value": "2048""#,
        r#""ieId": 139, "value": "32768""#,
        r#""ieId": 177, "value": "0""#,
        r#""ieName": "icmpTypeIPv6", "value": "128""#,
        r#""ieName": "icmpCodeIPv6", "value": "255""#,
        r#""ieName": "sourceMacAddress", "value": "00:11:22:33:44:55""#,
        r#""ieId": 80, "value": "66-77-88-99-AA-BB""#,
        r#""ieName": "vlanId", "value": "100""#,
        r#""ieId": 243, "value": "4095""#,
    ] {
        assert_eq!(refusal_of_filter_match(parameters), None, "{parameters}");
    }
}

/// The YANG model has `ieName` and `ieId` as a choice, which the reading of the file checks
/// before the Selector is made.  The Selector itself accepts both when they agree and refuses
/// them when they differ (the tests of `FilterMatchSelector::new`).
#[test]
fn filter_match_refuses_the_name_and_the_id_together() {
    for parameters in [
        r#""ieName": "protocolIdentifier", "ieId": 4, "value": "6""#,
        r#""ieName": "protocolIdentifier", "ieId": 8, "value": "6""#,
        r#""ieName": "foo", "ieId": 4, "value": "6""#,
    ] {
        let text = refusal_of_filter_match(parameters).expect("the file is refused");
        assert!(
            text.contains("only one case of the choice nameOrId may be present"),
            "{parameters}: {text}"
        );
    }
}

#[test]
fn filter_match_refuses_an_information_element_that_it_does_not_support() {
    for (parameters, reason) in [
        (
            r#""ieName": "octetDeltaCount", "value": "6""#,
            "unsupported IE for filterMatch: octetDeltaCount",
        ),
        (
            r#""ieName": "foo", "value": "6""#,
            "unsupported IE for filterMatch: foo",
        ),
        (
            r#""ieId": 99, "value": "6""#,
            "unsupported IE for filterMatch: ieId 99",
        ),
    ] {
        let text = refusal_of_filter_match(parameters).expect("the file is refused");
        assert!(text.contains(reason), "{parameters}: {text}");
    }
}

#[test]
fn filter_match_refuses_a_value_that_does_not_fit_the_information_element() {
    for (parameters, reason) in [
        (
            r#""ieName": "protocolIdentifier", "value": "256""#,
            "invalid protocol value: 256",
        ),
        (
            r#""ieName": "protocolIdentifier", "value": "ICMPv6""#,
            "invalid protocol value: ICMPv6",
        ),
        (
            r#""ieName": "protocolIdentifier", "value": " 6""#,
            "invalid protocol value:  6",
        ),
        (
            r#""ieName": "ipDiffServCodePoint", "value": "64""#,
            "invalid DSCP: 64 (0 to 63)",
        ),
        (
            r#""ieName": "ipPrecedence", "value": "8""#,
            "invalid IP precedence: 8 (0 to 7)",
        ),
        (
            r#""ieName": "flowLabelIPv6", "value": "1048576""#,
            "invalid flow label: 1048576 (0 to 1048575)",
        ),
        (
            r#""ieName": "sourceMacAddress", "value": "00:11:22:33:44""#,
            "invalid MAC address: 00:11:22:33:44",
        ),
        (
            r#""ieName": "postSourceMacAddress", "value": "0011.2233.4455""#,
            "invalid MAC address: 0011.2233.4455",
        ),
        (
            r#""ieName": "dot1qVlanId", "value": "4096""#,
            "invalid VLAN ID: 4096 (0 to 4095)",
        ),
        (
            r#""ieName": "icmpTypeCodeIPv6", "value": "65536""#,
            "invalid ICMP type and code: 65536 (0 to 65535)",
        ),
        (
            r#""ieName": "icmpTypeIPv4", "value": "256""#,
            "invalid ICMP type: 256 (0 to 255)",
        ),
        (
            r#""ieName": "icmpCodeIPv6", "value": "echo""#,
            "invalid ICMP code: echo",
        ),
        (
            r#""ieName": "ipVersion", "value": "5""#,
            "invalid IP version: 5 (4 or 6)",
        ),
        (
            r#""ieName": "nextHeaderIPv6", "value": "ICMPv6""#,
            "invalid protocol value: ICMPv6",
        ),
        (
            r#""ieName": "sourceTransportPort", "value": "70000""#,
            "invalid port: 70000",
        ),
        (
            r#""ieName": "sourceIPv4Address", "value": "::1""#,
            "invalid IPv4 address: ::1",
        ),
        (
            r#""ieName": "destinationIPv6Address", "value": "10.0.0.1""#,
            "invalid IPv6 address: 10.0.0.1",
        ),
    ] {
        let text = refusal_of_filter_match(parameters).expect("the file is refused");
        assert!(text.contains(reason), "{parameters}: {text}");
    }
}

#[test]
fn settings_that_cannot_be_done_are_refused() {
    let udp = r#""destinationPort": 2055"#;
    assert!(GOOD.contains(udp));
    let text = GOOD.replacen(udp, &format!(r#"{udp}, "rateLimit": 1000"#), 1);
    let file = ConfigFile::new("unsupported", &text);
    let out = run(&["--config", &file.path()]);
    assert_eq!(out.status.code(), Some(1));
    let text = stderr(&out);
    assert!(text.contains("rateLimit"), "{text}");
}

#[test]
fn a_direction_that_cannot_be_observed_is_warned_about() {
    let text = GOOD.replacen(r#""direction": "both""#, r#""direction": "ingress""#, 1);
    let file = ConfigFile::new("direction", &text);
    let out = run(&["--config", &file.path(), "-m", "0"]);
    let text = stderr(&out);
    let line = "rsoftflowd: warning: observationPoint: direction is not supported yet, \
                both directions are observed";
    assert!(text.lines().any(|l| l == line), "{text}");
}

#[test]
fn the_destination_of_the_file_overrides_the_command_line() {
    let file = ConfigFile::new("destination", GOOD);
    let out = run(&["--config", &file.path(), "-n", "127.0.0.1:9", "-m", "0"]);
    let text = stderr(&out);
    let line = "rsoftflowd: warning: the configuration file overrides -n";
    assert!(text.lines().any(|l| l == line), "{text}");
}

#[test]
fn destinations_with_different_protocols_are_refused() {
    let udp = r#""udpExporter": {"destinationIPAddress": "127.0.0.1", "destinationPort": 2055}}"#;
    assert!(GOOD.contains(udp));
    let second = r#", {"name": "Second", "tcpExporter": {"destinationIPAddress": "127.0.0.1"}}"#;
    let file = ConfigFile::new(
        "protocols",
        &GOOD.replacen(udp, &format!("{udp}{second}"), 1),
    );
    let out = run(&["--config", &file.path()]);
    assert_eq!(out.status.code(), Some(1));
    let text = stderr(&out);
    let line =
        "  exportingProcess: destinations with different transport protocols are not supported";
    assert!(text.lines().any(|l| l == line), "{text}");
}

#[test]
fn a_template_refresh_of_zero_is_refused() {
    let udp = r#""destinationPort": 2055"#;
    let text = GOOD.replacen(udp, &format!(r#"{udp}, "templateRefreshPacket": 0"#), 1);
    let file = ConfigFile::new("refresh", &text);
    let out = run(&["--config", &file.path()]);
    assert_eq!(out.status.code(), Some(1));
    let text = stderr(&out);
    let line = "  exportingProcess: a template refresh of 0 is not supported";
    assert!(text.lines().any(|l| l == line), "{text}");
}

#[test]
fn max_flows_of_the_file_overrides_the_command_line() {
    let text = GOOD.replacen(
        r#""timeoutCache": {"#,
        r#""timeoutCache": {"maxFlows": 4096, "#,
        1,
    );
    assert_ne!(text, GOOD);
    let file = ConfigFile::new("max-flows", &text);
    let out = run(&["--config", &file.path(), "-m", "10"]);
    let line = "rsoftflowd: warning: the configuration file overrides -m";
    assert!(stderr(&out).lines().any(|l| l == line), "{}", stderr(&out));

    let text = text.replacen("4096", "0", 1);
    let file = ConfigFile::new("max-flows-zero", &text);
    let out = run(&["--config", &file.path()]);
    assert_eq!(out.status.code(), Some(1));
    let line = "  cache: maxFlows of 0 is not supported";
    assert!(stderr(&out).lines().any(|l| l == line), "{}", stderr(&out));
}

#[test]
fn a_counter_watermark_outside_1_to_100_is_refused() {
    for watermark in [0, 101] {
        let text = GOOD.replacen(
            r#""name": "Flow cache","#,
            &format!(r#""name": "Flow cache", "counterWatermark": {watermark},"#),
            1,
        );
        assert_ne!(text, GOOD);
        let file = ConfigFile::new("watermark", &text);
        let out = run(&["--config", &file.path()]);
        assert_eq!(out.status.code(), Some(1));
        let text = stderr(&out);
        assert!(text.contains("counterWatermark"), "{text}");
        assert!(text.contains("1..100"), "{text}");
    }
}

/// `GOOD` with a Collecting Process whose UDP collector has `leaves`.
fn with_collector(leaves: &str) -> String {
    GOOD.replacen(
        r#""selectionProcess": [
    {"name""#,
        &format!(
            r#""collectingProcess": [{{"name": "In", "udpCollector": [{{"name": "Psamp"{leaves}}}]}}],
  "selectionProcess": [
    {{"name""#
        ),
        1,
    )
}

#[test]
fn a_udp_collector_is_the_input_of_psamp() {
    // The port is taken, so that the run ends at the bind of -R.
    let taken = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let text = with_collector(&format!(
        r#", "localPort": {port}, "receiveBufferSize": 8192"#
    ));
    assert_ne!(text, GOOD);
    let file = ConfigFile::new("udp-collector", &text);
    let out = run(&["--config", &file.path()]);
    assert_eq!(out.status.code(), Some(1));
    let text = stderr(&out);
    assert!(
        text.contains(&format!("bind to UDP port {port} failed")),
        "{text}"
    );
}

#[test]
fn netflow9_refuses_the_absolute_times_in_a_cache_layout() {
    // RFC 6728 names of the Information Elements 150 to 157.
    let v9 = GOOD.replacen("2055}", r#"2055, "ipfixVersion": 9}"#, 1);
    for unit in ["Seconds", "Milliseconds", "Microseconds", "Nanoseconds"] {
        for edge in ["flowStart", "flowEnd"] {
            let name = format!("{edge}{unit}");
            let text = v9.replacen(
                r#""ieName": "octetDeltaCount"}"#,
                &format!(r#""ieName": "octetDeltaCount"}}, {{"name": "T", "ieName": "{name}"}}"#),
                1,
            );
            assert_ne!(text, v9);
            let file = ConfigFile::new(&name, &text);
            let out = run(&["--config", &file.path(), "-r", "/dev/null"]);
            assert_eq!(out.status.code(), Some(1), "{name}");
            let err = stderr(&out);
            assert!(
                err.contains("cannot be exported with NetFlow v9"),
                "{name}: {err}"
            );
        }
    }
}

/// A pcap file of `count` UDP flows over IPv4, one packet each.
fn udp_pcap(count: u8) -> Vec<u8> {
    let mut out = Vec::new();
    for word in [0xa1b2_c3d4u32, 0x0004_0002, 0, 0, 65535, 1] {
        out.extend_from_slice(&word.to_le_bytes());
    }
    for n in 0..count {
        let mut frame = vec![0; 12];
        frame.extend_from_slice(&[8, 0, 0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0]);
        frame.extend_from_slice(&[10, 0, 0, n + 1, 10, 0, 1, 1]);
        frame.extend_from_slice(&[4, 0, 0, 53, 0, 8, 0, 0]);
        let length = frame.len() as u32;
        for word in [1_700_000_000, 0, length, length] {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out.extend_from_slice(&frame);
    }
    out
}

/// The datagrams of a NetFlow `version` export of `flows` flows with the Layout `fields`.
fn fixed_export(name: &str, version: u8, leaves: &str, fields: &str, flows: u8) -> Vec<Vec<u8>> {
    let collector = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    collector
        .set_read_timeout(Some(std::time::Duration::from_secs(1)))
        .unwrap();
    let port = collector.local_addr().unwrap().port();
    let text = GOOD
        .replacen(
            "2055}",
            &format!(r#"{port}, "ipfixVersion": {version}{leaves}}}"#),
            1,
        )
        .replacen(r#"{"name": "F", "ieName": "octetDeltaCount"}"#, fields, 1);
    let config = ConfigFile::new(name, &text);
    let pcap = std::env::temp_dir().join(format!("{name}-{}.pcap", std::process::id()));
    std::fs::write(&pcap, udp_pcap(flows)).unwrap();
    let out = run(&["--config", &config.path(), "-r", pcap.to_str().unwrap()]);
    let _ = std::fs::remove_file(&pcap);
    assert!(out.status.success(), "{}", stderr(&out));
    let mut datagrams = Vec::new();
    let mut buffer = [0; 2048];
    while let Ok(length) = collector.recv(&mut buffer) {
        datagrams.push(buffer[..length].to_vec());
    }
    datagrams
}

const FIXED_FIELDS: &str = r#"
    {"name": "s", "ieName": "sourceIPv4Address", "isFlowKey": [null]},
    {"name": "d", "ieName": "destinationIPv4Address", "isFlowKey": [null]},
    {"name": "sp", "ieName": "sourceTransportPort", "isFlowKey": [null]},
    {"name": "dp", "ieName": "destinationTransportPort", "isFlowKey": [null]},
    {"name": "p", "ieName": "protocolIdentifier"},
    {"name": "o", "ieName": "octetDeltaCount"},
    {"name": "n", "ieName": "packetDeltaCount"}"#;

#[test]
fn a_cache_layout_is_exported_with_netflow_v1_and_v5() {
    for (version, header) in [(1u8, 16), (5, 24)] {
        let name = format!("fixed-v{version}");
        let datagrams = fixed_export(&name, version, "", FIXED_FIELDS, 1);
        assert_eq!(datagrams.len(), 1);
        let d = &datagrams[0];
        assert_eq!((d[1], d[3], d.len()), (version, 1, header + 48));
        let record = &d[header..];
        assert_eq!(record[..8], [10, 0, 0, 1, 10, 0, 1, 1]);
        // One packet of 28 octets, from port 1024 to port 53.
        assert_eq!(record[16..24], [0, 0, 0, 1, 0, 0, 0, 28]);
        assert_eq!(record[32..36], [4, 0, 0, 53]);
        // protocolIdentifier is a non-key field.
        assert_eq!(record[38], 17);
        // The Layout has no time.
        assert_eq!(record[24..32], [0; 8]);
    }
}

#[test]
fn netflow_v5_datagrams_fit_max_packet_size() {
    // (maxPacketSize, records of the first datagram of 35)
    for (size, first) in [(0, 30), (1456, 29), (500, 9), (40, 1)] {
        let name = format!("mps-{size}");
        let leaves = format!(r#", "maxPacketSize": {size}"#);
        let datagrams = fixed_export(&name, 5, &leaves, FIXED_FIELDS, 35);
        assert_eq!(usize::from(datagrams[0][3]), first, "{size}");
        let records: usize = datagrams.iter().map(|d| usize::from(d[3])).sum();
        assert_eq!(records, 35);
    }
}

#[test]
fn extended_version_errors_are_reported_at_startup() {
    let unknown = GOOD.replacen(
        "2055}",
        r#"2055, "ipfixVersion": 0, "rsoftflowd:extendedVersion": "unknown"}"#,
        1,
    );
    let file = ConfigFile::new("ext-unknown", &unknown);
    let out = run(&["--config", &file.path()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("extendedVersion unknown is not supported"),
        "{}",
        stderr(&out)
    );

    let udp = r#""udpExporter": {"destinationIPAddress": "127.0.0.1", "destinationPort": 2055}}"#;
    let first = r#""udpExporter": {"destinationIPAddress": "127.0.0.1", "destinationPort": 2055, "ipfixVersion": 0, "rsoftflowd:extendedVersion": "ntopng"}}"#;
    let second = r#", {"name": "Second", "udpExporter": {"destinationIPAddress": "127.0.0.2", "destinationPort": 2055, "ipfixVersion": 0, "rsoftflowd:extendedVersion": "other"}}"#;
    let differ = GOOD.replacen(udp, &format!("{first}{second}"), 1);
    let file = ConfigFile::new("ext-differ", &differ);
    let out = run(&["--config", &file.path()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("destinations with different extendedVersion values"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn ipfix_version_0_exports_ntopng_with_and_without_cache_layout() {
    for (name, with_layout, extra) in [
        ("ntopng-layout-default", true, r#""ipfixVersion": 0"#),
        (
            "ntopng-layout-explicit",
            true,
            r#""ipfixVersion": 0, "rsoftflowd:extendedVersion": "ntopng""#,
        ),
        ("ntopng-preset-default", false, r#""ipfixVersion": 0"#),
    ] {
        let receiver = zmtp::Subscriber::bind(0, b"flow");
        let port = receiver.port();

        let mut text = GOOD.replacen("2055}", &format!("{port}, {extra}}}"), 1);
        text = text.replacen(
            r#""timeoutCache": {"#,
            r#""timeoutCache": {"maxFlows": 1, "#,
            1,
        );
        if with_layout {
            text = text.replacen(
                r#"{"name": "F", "ieName": "octetDeltaCount"}"#,
                FIXED_FIELDS,
                1,
            );
        } else {
            text = text.replacen(
                r#",
      "cacheLayout": {"cacheField": [{"name": "F", "ieName": "octetDeltaCount"}]}"#,
                "",
                1,
            );
        }
        let file = ConfigFile::new(name, &text);
        let pcap = udp_pcap(10);
        let mut child = Command::new(env!("CARGO_BIN_EXE_rsoftflowd"))
            .args(["--config", &file.path(), "-r", "-"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("Failed to spawn rsoftflowd");
        let mut stdin = child.stdin.take().unwrap();
        let stderr_pipe = child.stderr.take().unwrap();
        {
            use std::io::{BufRead, BufReader, Write};
            // Write the pcap global header so libpcap opens stdin, then wait for rsoftflowd to
            // finish connecting its ZMQ PUB socket before sending the packets.
            stdin.write_all(&pcap[..24]).unwrap();
            stdin.flush().unwrap();
            let mut reader = BufReader::new(stderr_pipe);
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 {
                if line.contains("Exporting flows from") {
                    break;
                }
                line.clear();
            }
            assert!(
                receiver.wait_subscribed(),
                "{name}: no subscriber connection"
            );
            // Keep draining stderr in the background so the child never blocks on pipe writes.
            std::thread::spawn(move || {
                let mut rest = String::new();
                let _ = std::io::Read::read_to_string(&mut reader, &mut rest);
            });
            // Sending 10 distinct flows with maxFlows=1 evicts flows while stdin is open.
            stdin.write_all(&pcap[24..]).unwrap();
            stdin.flush().unwrap();
        }

        let parts = receiver.recv(std::time::Duration::from_secs(5));
        let parts = match parts {
            Some(p) => p,
            None => {
                let _ = child.kill();
                let out = child.wait_with_output().unwrap();
                panic!("{name}: no ZMQ message received; stderr: {}", stderr(&out));
            }
        };
        drop(stdin);
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{name}: {}", stderr(&out));
        assert_eq!(parts[0].len(), 36, "{name}");
        assert_eq!(&parts[0][..4], b"flow", "{name}");
        assert!(parts[1].len() > 2, "{name}");
        // TLV payload header: TLV_VERSION = 1, TLV_FORMAT_TLV = 1.
        assert_eq!(&parts[1][..2], &[1, 1], "{name}");
        // The destination address of the flows is in the record.
        assert!(
            parts[1].windows(8).any(|w| w == b"10.0.1.1"),
            "{name}: {:?}",
            parts[1]
        );
    }
}

/// A pcap file of Ethernet with one IPv4/UDP packet from 10.0.0.1 to 10.0.0.2.
fn one_udp_packet_pcap() -> Vec<u8> {
    let mut frame = vec![0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x08, 0x00];
    frame.extend_from_slice(&[0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0]);
    frame.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
    frame.extend_from_slice(&[0x04, 0, 0x00, 0x35, 0, 8, 0, 0]);
    let mut file = Vec::new();
    // Magic, version 2.4, time zone, accuracy, snapshot length, link type.
    for word in [0xa1b2_c3d4u32, 0x0004_0002, 0, 0, 65535, 1] {
        file.extend_from_slice(&word.to_le_bytes());
    }
    let length = frame.len() as u32;
    for word in [1_700_000_000u32, 0, length, length] {
        file.extend_from_slice(&word.to_le_bytes());
    }
    file.extend_from_slice(&frame);
    file
}

#[test]
fn every_exporting_process_of_the_cache_receives_the_flow() {
    let receivers: Vec<_> = (0..2)
        .map(|_| {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            socket
        })
        .collect();
    let port = |i: usize| receivers[i].local_addr().unwrap().port();
    let config = format!(
        r#"{{
  "observationPoint": [{{"name": "P", "observationDomainId": 1, "selectionProcess": ["S"]}}],
  "selectionProcess": [{{"name": "S",
     "selector": [{{"name": "all", "selectAll": [null]}}], "cache": "C"}}],
  "cache": [{{"name": "C", "timeoutCache": {{
      "cacheLayout": {{"direction": "unidirectional", "cacheField": [
        {{"name": "s", "ieName": "sourceIPv4Address", "isFlowKey": [null]}},
        {{"name": "o", "ieName": "octetDeltaCount"}}]}}}},
     "exportingProcess": ["ipfix", "v5"]}}],
  "exportingProcess": [
    {{"name": "ipfix", "destination": [{{"name": "D",
       "udpExporter": {{"destinationIPAddress": "127.0.0.1", "destinationPort": {}}}}}]}},
    {{"name": "v5", "destination": [{{"name": "D",
       "udpExporter": {{"destinationIPAddress": "127.0.0.1", "destinationPort": {},
                       "ipfixVersion": 5}}}}]}}
  ]
}}"#,
        port(0),
        port(1)
    );
    let file = ConfigFile::new("two-exporters", &config);
    // The name of the file is unique as that of a configuration file is.
    let pcap = ConfigFile::new("two-exporters-pcap", "");
    std::fs::write(&pcap.0, one_udp_packet_pcap()).unwrap();
    let out = run(&["--config", &file.path(), "-r", &pcap.path()]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let mut buf = [0u8; 2048];
    for (receiver, version) in receivers.iter().zip([10u16, 5]) {
        let (length, _) = receiver.recv_from(&mut buf).unwrap();
        assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), version);
        assert!(length > 24);
    }
    // One flow, exported twice.
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("Flows exported: 2"), "{text}");
}

#[test]
fn each_cache_has_its_own_sequence_numbers() {
    let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let port = receiver.local_addr().unwrap().port();
    let cache = |name: &str, exporter: &str| {
        format!(
            r#"{{"name": "{name}", "timeoutCache": {{"cacheLayout": {{"cacheField": [
            {{"name": "o", "ieName": "octetDeltaCount"}}]}}}}, "exportingProcess": [{exporter}]}}"#
        )
    };
    // The first Cache discards what it measures; the other two share one Exporting Process.
    let config = format!(
        r#"{{
  "observationPoint": [{{"name": "P", "observationDomainId": 1,
     "selectionProcess": ["S0", "S1", "S2"]}}],
  "selectionProcess": [
    {{"name": "S0", "selector": [{{"name": "all", "selectAll": [null]}}], "cache": "C0"}},
    {{"name": "S1", "selector": [{{"name": "all", "selectAll": [null]}}], "cache": "C1"}},
    {{"name": "S2", "selector": [{{"name": "all", "selectAll": [null]}}], "cache": "C2"}}],
  "cache": [{}, {}, {}],
  "exportingProcess": [{{"name": "E", "destination": [{{"name": "D",
     "udpExporter": {{"destinationIPAddress": "127.0.0.1", "destinationPort": {port}}}}}]}}]
}}"#,
        cache("C0", ""),
        cache("C1", "\"E\""),
        cache("C2", "\"E\""),
    );
    let file = ConfigFile::new("three-caches", &config);
    let pcap = ConfigFile::new("three-caches-pcap", "");
    std::fs::write(&pcap.0, one_udp_packet_pcap()).unwrap();
    let out = run(&["--config", &file.path(), "-r", &pcap.path()]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let mut buf = [0u8; 2048];
    for _ in 0..2 {
        receiver.recv_from(&mut buf).unwrap();
        assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), 10);
        // Each Cache has its own Transport Session, so both start at 0.
        assert_eq!(u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]), 0);
    }
}
