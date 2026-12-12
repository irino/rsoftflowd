// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! `--config` reads and checks a goflowd configuration file.  It is not in the C version, and the
//! settings in the file are not used yet.

use std::process::{Command, Output};

const GOOD: &str = r#"{
  "observationPoint": [
    {"name": "pcap", "observationDomainId": 1, "ifName": ["eth0"],
     "direction": "ingress", "selectionProcess": ["All"]}
  ],
  "selectionProcess": [
    {"name": "All", "selector": [{"name": "Select all", "selectAll": [null]}],
     "cache": "Flow cache"}
  ],
  "cache": [
    {"name": "Flow cache",
     "timeoutCache": {"maxFlows": 4096, "activeTimeout": 5000, "idleTimeout": 10000,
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
        let path = std::env::temp_dir().join(format!(
            "rsoftflowd-cli-config-{}-{name}.json",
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
fn a_selector_that_is_not_implemented_is_refused_with_every_reason() {
    let selectors = r#"{"name": "M", "filterMatch": {"ieName": "protocolIdentifier", "value": "6"}},
        {"name": "H", "filterHash": {"selectedRange": [{"name": "r", "min": 0, "max": 9}]}}"#;
    let file = ConfigFile::new("selectors", &good_with_selector(selectors));
    let path = file.path();
    let out = run(&["--config", &path, "-m", "0"]);
    assert_eq!(out.status.code(), Some(1));
    let text = stderr(&out);
    assert!(
        text.starts_with(&format!(
            "rsoftflowd: cannot use the configuration file {path}:\n"
        )),
        "{text}"
    );
    assert!(
        text.contains(
            "unimplemented selector: filterMatch in selector 'M' of selection process 'All'"
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "unimplemented selector: filterHash in selector 'H' of selection process 'All'"
        ),
        "{text}"
    );
    // The reasons are the end of it: the checks of the other options are not reached.
    assert!(!text.contains("Invalid maximum flows"), "{text}");
}

#[test]
fn the_selectors_that_are_implemented_are_accepted() {
    let selectors = r#"{"name": "N", "sampCountBased": {"packetInterval": 1, "packetSpace": 3}},
        {"name": "T", "sampTimeBased": {"timeInterval": 1000, "timeSpace": 1000}},
        {"name": "R", "sampRandOutOfN": {"size": 1, "population": 4}},
        {"name": "P", "sampUniProb": {"probability": 0.5}}"#;
    let file = ConfigFile::new("implemented", &good_with_selector(selectors));
    let out = run(&["--config", &file.path(), "-m", "0"]);
    assert!(
        stderr(&out).starts_with("Invalid maximum flows\n"),
        "{}",
        stderr(&out)
    );
}
