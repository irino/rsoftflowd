// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2002 Damien Miller <djm@mindrot.org>
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The errors of the command line of rsoftflowd, in the text of the C version.
//!
//! This is a module of the library and not of `opts.rs`: `build.rs` includes `opts.rs` to make the
//! manual page and does not have the rest of the crate.

use clap::error::{ContextKind, ContextValue, ErrorKind};
use clap::parser::ValueSource;
use clap::{CommandFactory, FromArgMatches};

use crate::config::{self, Ipfix};
use crate::exporter::export_common::{
    IPFIX_SOFTFLOWD_LIMIT_L4_PAYLOAD_SIZE, IPFIX_SOFTFLOWD_MIN_L4_PAYLOAD_SIZE,
    ipfix_set_max_l4_payload_size,
};
use crate::netsock::recvsock;
use crate::opts::RsoftflowdArgs;
use crate::selector;
use crate::usage::{PROGNAME, die_usage, print_usage};
use std::net::{ToSocketAddrs, UdpSocket};

/// Parses the command line of rsoftflowd, and writes the errors as the C version does.
///
/// Original: softflowd.c / options.c, getopt_long() and die_usage().  clap finds the
/// error; the text, the usage and the exit status are those of C:
///
/// - an option that takes a value takes the next word, also one that begins with "-",
///   as getopt() does;
/// - `-h` writes the usage to standard error and exits with 0;
/// - the other errors write the message and the usage and exit with 1.
pub fn parse_daemon_args_or_exit() -> RsoftflowdArgs {
    let command = RsoftflowdArgs::command().mut_args(|arg| {
        // The words of the filter (the positional argument) are not options' values: a word
        // that begins with "-" there is an option, as in getopt().
        if !arg.is_positional() && arg.get_action().takes_values() {
            arg.allow_hyphen_values(true)
        } else {
            arg
        }
    });
    let argv: Vec<std::ffi::OsString> = std::env::args_os().collect();
    match command.clone().try_get_matches_from(&argv) {
        Ok(mut matches) => {
            // The positions are read before the values are taken out of the matches.
            let ctl_before_read = matches
                .index_of("ctlsock")
                .zip(matches.index_of("pcap_file"))
                .is_some_and(|(c, r)| c < r);
            let from_command_line: Vec<String> = matches
                .ids()
                .filter(|id| matches.value_source(id.as_str()) == Some(ValueSource::CommandLine))
                .map(|id| id.as_str().to_string())
                .collect();
            match RsoftflowdArgs::from_arg_matches_mut(&mut matches) {
                Ok(mut args) => {
                    args.from_command_line = from_command_line;
                    // C: -r switches the control socket off, so a -c before it has no effect.
                    if ctl_before_read {
                        args.ctlsock = Some("none".to_string());
                    }
                    args
                }
                Err(e) => e.exit(),
            }
        }
        Err(e) => die_clap_error(&command, &e, &argv),
    }
}

/// Reads and checks the configuration file of `--config`, and exits with 1 when it cannot.
///
/// This option does not exist in the C version.  The file is read, checked, and its Selection
/// Processes are made and used on the packets; and the settings
/// of the Observation Point and of the Exporting Process replace those of the command line.
pub fn load_config_or_exit(args: &mut RsoftflowdArgs) -> Option<Ipfix> {
    let path = args.config.clone()?;
    let path = path.as_str();
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("{PROGNAME}: cannot read the configuration file {path}: {e}");
        std::process::exit(1);
    });
    let config = match config::load(&text) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("{PROGNAME}: invalid configuration file {path}: {e}");
            std::process::exit(1);
        }
    };
    // A configuration that is valid for the model can still ask for what is not implemented.
    if let Err(errors) = selector::build(&config) {
        eprintln!("{PROGNAME}: cannot use the configuration file {path}:");
        for e in errors {
            eprintln!("  {e}");
        }
        std::process::exit(1);
    }
    let errors = config::unsupported::check(&config);
    if !errors.is_empty() {
        eprintln!("{PROGNAME}: cannot use the configuration file {path}:");
        for e in errors {
            eprintln!("  {e}");
        }
        std::process::exit(1);
    }
    match config::pipeline::resolve(&config) {
        Ok(found) => {
            for unused in found.unused {
                eprintln!("{PROGNAME}: warning: {unused} is not used");
            }
        }
        Err(errors) => {
            eprintln!("{PROGNAME}: cannot use the configuration file {path}:");
            for e in errors {
                eprintln!("  {e}");
            }
            std::process::exit(1);
        }
    }
    match config::apply::apply(&config, args) {
        Ok(warnings) => {
            for warning in warnings {
                eprintln!("{PROGNAME}: warning: {warning}");
            }
        }
        Err(errors) => {
            eprintln!("{PROGNAME}: cannot use the configuration file {path}:");
            for e in errors {
                eprintln!("  {e}");
            }
            std::process::exit(1);
        }
    }
    match config::apply::check_layout(&config, args) {
        Ok(warnings) => {
            for warning in warnings {
                eprintln!("{PROGNAME}: warning: {warning}");
            }
        }
        Err(errors) => {
            eprintln!("{PROGNAME}: cannot use the configuration file {path}:");
            for e in errors {
                eprintln!("  {e}");
            }
            std::process::exit(1);
        }
    }
    Some(config)
}

/// The long name in the text of a clap error ("--read <pcap_file>" is "read").
fn clap_error_long_name(e: &clap::Error) -> Option<String> {
    match e.get(ContextKind::InvalidArg) {
        Some(ContextValue::String(text)) => {
            let long = text.strip_prefix("--")?;
            Some(long.split([' ', '=']).next()?.to_string())
        }
        _ => None,
    }
}

/// Writes the C text of an error that clap found, and exits.
fn die_clap_error(command: &clap::Command, e: &clap::Error, argv: &[std::ffi::OsString]) -> ! {
    let prog = argv.first().map_or_else(
        || PROGNAME.to_string(),
        |a| a.to_string_lossy().into_owned(),
    );
    let long = clap_error_long_name(e);
    match e.kind() {
        // -h: C writes the usage to standard error and exits with 0.
        ErrorKind::DisplayHelp => {
            print_usage();
            std::process::exit(0);
        }
        ErrorKind::DisplayVersion => e.exit(),
        ErrorKind::UnknownArgument => {
            let arg = match e.get(ContextKind::InvalidArg) {
                Some(ContextValue::String(text)) => text.clone(),
                _ => String::new(),
            };
            if let Some(long) = arg.strip_prefix("--") {
                // getopt_long(): a short form that fits two or more long options is ambiguous.
                let name = long.split('=').next().unwrap_or(long);
                let candidates: Vec<String> = command
                    .get_arguments()
                    .filter_map(|a| a.get_long())
                    .filter(|l| !name.is_empty() && l.starts_with(name))
                    .map(|l| format!("'--{l}'"))
                    .collect();
                if candidates.len() > 1 {
                    eprintln!(
                        "{prog}: option '--{name}' is ambiguous; possibilities: {}",
                        candidates.join(" ")
                    );
                } else {
                    eprintln!("{prog}: unrecognized option '--{long}'");
                }
            } else {
                let c = arg.trim_start_matches('-').chars().next().unwrap_or('?');
                eprintln!("{prog}: invalid option -- '{c}'");
            }
            die_usage("Invalid commandline option.\n");
        }
        ErrorKind::ArgumentConflict => {
            // A source (-i, -r, -R) that is given twice, or two sources.
            if matches!(long.as_deref(), Some("interface" | "read" | "psamp-port")) {
                die_usage("Packet source already specified.\n\n");
            }
            exit_with(e)
        }
        ErrorKind::InvalidValue | ErrorKind::ValueValidation | ErrorKind::WrongNumberOfValues => {
            let Some(long) = long else { exit_with(e) };
            // An empty value ("-m ''", "--max-flows=") is a value, and C refuses it with the
            // text of the option; a value is missing only when the option is the last word.
            let empty_value_given = argv
                .iter()
                .skip(1)
                .any(|w| w.is_empty() || w.to_string_lossy().ends_with('='));
            let value_missing = !empty_value_given
                && !matches!(
                    e.get(ContextKind::InvalidValue),
                    Some(ContextValue::String(v)) if !v.is_empty()
                );
            if value_missing {
                // getopt(): the option is the last word.
                let arg = command
                    .get_arguments()
                    .find(|a| a.get_long() == Some(long.as_str()));
                if argv
                    .last()
                    .is_some_and(|w| w.to_string_lossy().starts_with("--"))
                {
                    eprintln!("{prog}: option '--{long}' requires an argument");
                } else if let Some(short) = arg.and_then(|a| a.get_short()) {
                    eprintln!("{prog}: option requires an argument -- '{short}'");
                }
                die_usage("Invalid commandline option.\n");
            }
            match long.as_str() {
                "track" => die_usage("Unknown flow tracking level\n"),
                "export-protocol" => die_usage("Unknown transport layer protocol\n"),
                "flow-lookup" => die_usage("Invalid flow lookup mode\n\n"),
                "absolute-time" => die_usage("Unknown time format\n"),
                "max-flows" => die_usage("Invalid maximum flows\n\n"),
                "hoplimit" => die_usage("Invalid hop limit\n\n"),
                "sampling-rate" => die_usage("Invalid sampling rate\n\n"),
                "snaplen" => die_usage("Invalid capture length\n\n"),
                "pcap-buffer-size" => die_usage("Invalid pcap buffer size\n\n"),
                "psamp-port" => die_usage("Invalid -R port\n\n"),
                "max-l4-payload-size" => die_usage("Invalid maximum L4 payload size\n\n"),
                "template-initial-count" => die_usage("Invalid template initial count\n\n"),
                "template-refresh-packets" => die_usage("Invalid template refresh packets\n\n"),
                "template-refresh-seconds" => die_usage("Invalid template refresh seconds\n\n"),
                "mpls-labels" => die_usage("Invalid number of MPLS label (1 to 10)\n\n"),
                "mpls-octets" => die_usage("Invalid MPLS octets mode (include or exclude)\n\n"),
                "netflow-version" => {
                    eprintln!("Invalid NetFlow version");
                    std::process::exit(1);
                }
                _ => exit_with(e),
            }
        }
        _ => exit_with(e),
    }
}

/// Writes the error as clap does and exits with 1 (clap exits with 2).  An error of a value
/// that C knows has its own text above; this is what is left (D34: a number is read as a
/// whole decimal number by both programs).
fn exit_with(e: &clap::Error) -> ! {
    let _ = e.print();
    std::process::exit(1);
}

/// Why an argument of -n is refused.  Original: options.c, `parse_hostport()`.
pub enum HostPortError {
    /// "Invalid -n argument." with the usage.
    Invalid,
    /// The name or the port does not resolve: the message only, without the usage.
    NoAddresses(String),
}

pub fn normalize_collector_addr(s: &str) -> Option<String> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let (host, port) = if s.starts_with('[') {
        let idx = s.find(']')?;
        let host = &s[1..idx];
        let rest = &s[idx + 1..];
        let port = if rest.is_empty() {
            "4739"
        } else if let Some(p) = rest.strip_prefix(':') {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            if let Ok(n) = p.parse::<u64>() {
                if n > 65535 {
                    return None;
                }
            } else {
                return None;
            }
            p
        } else {
            return None;
        };
        (host, port)
    } else if let Some(last_idx) = s.rfind(':') {
        let host_part = &s[..last_idx];
        let port_part = &s[last_idx + 1..];
        let is_ipv6_without_brackets = host_part.matches(':').count() >= 1;
        if is_ipv6_without_brackets {
            let is_valid_port = !port_part.is_empty()
                && port_part.bytes().all(|b| b.is_ascii_digit())
                && port_part.parse::<u64>().is_ok_and(|n| n <= 65535);
            let is_valid_ipv6 = host_part.parse::<std::net::Ipv6Addr>().is_ok();
            if is_valid_port && is_valid_ipv6 {
                (host_part, port_part)
            } else if s.parse::<std::net::Ipv6Addr>().is_ok() {
                (s, "4739")
            } else {
                return None;
            }
        } else {
            if host_part.is_empty() || port_part.is_empty() {
                return None;
            }
            if !port_part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            if let Ok(n) = port_part.parse::<u64>() {
                if n > 65535 {
                    return None;
                }
            } else {
                return None;
            }
            (host_part, port_part)
        }
    } else {
        (s, "4739")
    };

    if host.contains(':') && !host.starts_with('[') {
        Some(format!("[{host}]:{port}"))
    } else {
        Some(format!("{host}:{port}"))
    }
}

pub fn validate_hostport(s: &str) -> Result<(), HostPortError> {
    let normalized = normalize_collector_addr(s).ok_or(HostPortError::Invalid)?;
    let (host, port) = match normalized.rfind(':') {
        Some(idx) => (&normalized[..idx], &normalized[idx + 1..]),
        None => ("", ""),
    };
    let resolved = normalized
        .to_socket_addrs()
        .is_ok_and(|mut addrs| addrs.next().is_some());
    if resolved {
        Ok(())
    } else {
        Err(HostPortError::NoAddresses(format!(
            "No addresses found for [{host}]:{port}"
        )))
    }
}

/// Checks the options that each Exporting Process has: the payload size and `-n`.
pub fn validate_exporter_options(args: &RsoftflowdArgs) {
    if let Some(size) = args.max_l4_payload_size
        && !(IPFIX_SOFTFLOWD_MIN_L4_PAYLOAD_SIZE..=IPFIX_SOFTFLOWD_LIMIT_L4_PAYLOAD_SIZE)
            .contains(&(size as usize))
    {
        die_usage("Invalid maximum L4 payload size\n\n");
    }

    if let Some(ref col_str) = args.collector {
        if col_str.is_empty() {
            die_usage("Invalid -n argument.\n");
        }
        for addr_str in col_str.split(',') {
            let addr_str = addr_str.trim();
            if addr_str.is_empty() {
                die_usage("Invalid -n argument.\n");
            }
            match validate_hostport(addr_str) {
                Ok(()) => {}
                Err(HostPortError::Invalid) => die_usage("Invalid -n argument.\n"),
                Err(HostPortError::NoAddresses(msg)) => {
                    eprintln!("{msg}");
                    std::process::exit(1);
                }
            }
        }
    }
}

/// Checks the options.  Returns the socket of `-R`, which C makes while it reads the options.
pub fn validate_options(args: &RsoftflowdArgs) -> Option<UdpSocket> {
    if args.max_flows < 1 {
        die_usage("Invalid maximum flows\n\n");
    }
    if let Some(hl) = args.hoplimit
        && !(0..=255).contains(&hl)
    {
        die_usage("Invalid hop limit\n\n");
    }
    if let Some(labels) = args.max_num_label
        && !(1..=10).contains(&labels)
    {
        die_usage("Invalid number of MPLS label (1 to 10)\n\n");
    }
    if let Some(count) = args.template_initial_count
        && !(1..=100).contains(&count)
    {
        die_usage("Invalid template initial count\n\n");
    }
    if let Some(packets) = args.template_refresh_packets
        && !(1..=i32::MAX as u32).contains(&packets)
    {
        die_usage("Invalid template refresh packets\n\n");
    }
    if let Some(seconds) = args.template_refresh_timeout
        && seconds > i32::MAX as u32
    {
        die_usage("Invalid template refresh seconds\n\n");
    }
    validate_exporter_options(args);
    if let Some(size) = args.max_l4_payload_size {
        ipfix_set_max_l4_payload_size(size as usize);
    }
    let rsock = args
        .recv_port
        .map(|port| recvsock(port, args.recv_buffer_size));
    // C looks for the source after the options, so the errors of the options come first.
    if args.interface.is_none() && args.pcap_file.is_none() && rsock.is_none() {
        die_usage("-i, -r or -R option not specified.\n");
    }
    rsock
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_collector_addr() {
        assert_eq!(
            normalize_collector_addr("127.0.0.1"),
            Some("127.0.0.1:4739".to_string())
        );
        assert_eq!(
            normalize_collector_addr("127.0.0.1:9"),
            Some("127.0.0.1:9".to_string())
        );
        assert_eq!(
            normalize_collector_addr("localhost"),
            Some("localhost:4739".to_string())
        );
        assert_eq!(
            normalize_collector_addr("localhost:4739"),
            Some("localhost:4739".to_string())
        );
        assert_eq!(
            normalize_collector_addr("::1"),
            Some("[::1]:4739".to_string())
        );
        assert_eq!(
            normalize_collector_addr("2001:db8::1"),
            Some("[2001:db8::1]:4739".to_string())
        );
        assert_eq!(
            normalize_collector_addr("[::1]"),
            Some("[::1]:4739".to_string())
        );
        assert_eq!(
            normalize_collector_addr("[::1]:9"),
            Some("[::1]:9".to_string())
        );
        assert_eq!(normalize_collector_addr("127.0.0.1:65536"), None);
        assert_eq!(normalize_collector_addr(""), None);
    }
}
