// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! Puts the settings of a configuration into the options of the command line.
//!
//! What the file says wins over the command line, with a warning.  What the file does not say
//! is left to the command line.

use super::generated::{Direction, Ipfix, IpfixCache, IpfixExportingProcess};
use super::pipeline;
use crate::opts::RsoftflowdArgs;

/// The warnings that the changes made.
#[derive(Default)]
pub(crate) struct Warnings(pub(crate) Vec<String>);

impl Warnings {
    /// Warns when the option `id`, written `option`, was given on the command line.
    pub(crate) fn overrides(&mut self, args: &RsoftflowdArgs, id: &str, option: &str) {
        if args.from_command_line.iter().any(|given| given == id) {
            self.0
                .push(format!("the configuration file overrides {option}"));
        }
    }
}

/// Changes `args` as the Observation Point of `config` says.  `resolve()` has checked that
/// there is exactly one.
pub fn apply(config: &Ipfix, args: &mut RsoftflowdArgs) -> Result<Vec<String>, Vec<String>> {
    let mut warnings = Warnings::default();
    let mut errors = Vec::new();
    for point in &config.observation_point {
        let file = point.offline_file.as_ref();
        let interface = point.if_name.first();
        if file.is_some() || interface.is_some() {
            warnings.overrides(args, "interface", "-i");
            warnings.overrides(args, "pcap_file", "-r");
            warnings.overrides(args, "recv_port", "-R");
            args.recv_port = None;
            args.pcap_file = file.cloned();
            // -i is "[idx:]interface", so a name with a colon needs an index before it.
            args.interface = interface.filter(|_| file.is_none()).map(|name| {
                if name.contains(':') {
                    format!("0:{name}")
                } else {
                    name.clone()
                }
            });
        }
        if let Some(promiscuous) = point.promiscuous {
            warnings.overrides(args, "no_promisc", "-N");
            args.no_promisc = !promiscuous;
        }
        if let Some(length) = point.snap_length {
            warnings.overrides(args, "capture_length", "-C");
            match u32::try_from(length) {
                Ok(length) => args.capture_length = Some(length),
                Err(_) => errors.push(format!("observationPoint: snapLength {length} is negative")),
            }
        }
        if matches!(point.direction, Some(Direction::Ingress | Direction::Egress)) {
            warnings.0.push(
                "observationPoint: direction is not supported yet, both directions are observed"
                    .to_string(),
            );
        }
    }
    let path = pipeline::resolve(config)?;
    for cache in &config.cache {
        if cache.name.as_ref() == Some(&path.cache) {
            apply_cache(cache, args, &mut warnings, &mut errors);
        }
    }
    for exporter in &config.exporting_process {
        if exporter.name.as_ref() == Some(&path.exporting_process) {
            apply_exporter(exporter, args, &mut warnings, &mut errors);
        }
    }
    if errors.is_empty() {
        Ok(warnings.0)
    } else {
        Err(errors)
    }
}

/// The default of `destinationPort` without transport layer security (RFC 6728).
const IPFIX_PORT: u16 = 4739;
/// The default of `ipfixVersion` (RFC 6728).
const IPFIX_VERSION: u16 = 10;

/// The default of `templateRefreshTimeout` in seconds (RFC 6728).
const TEMPLATE_REFRESH_TIMEOUT: u32 = 600;

/// What one `destination` says.
#[derive(Default)]
struct Destination {
    protocol: &'static str,
    /// The addresses; SCTP can give several.
    addresses: Vec<String>,
    port: Option<u16>,
    version: Option<u16>,
    sources: Vec<String>,
    /// `templateRefreshPacket` and `templateRefreshTimeout`, of UDP only.
    templates: (Option<u32>, Option<u32>),
}

/// Changes `args` as the destinations of the Exporting Process say.  rsoftflowd has one
/// protocol, one version and one source address for all destinations.
fn apply_exporter(
    exporter: &IpfixExportingProcess,
    args: &mut RsoftflowdArgs,
    warnings: &mut Warnings,
    errors: &mut Vec<String>,
) {
    let mut destinations = Vec::new();
    for destination in &exporter.destination {
        macro_rules! take {
            ($field:ident, $protocol:literal) => {
                if let Some(e) = &destination.$field {
                    destinations.push(Destination {
                        protocol: $protocol,
                        addresses: e.destination_ipaddress.iter().cloned().collect(),
                        port: e.destination_port,
                        version: e.ipfix_version,
                        sources: e.source_ipaddress.iter().cloned().collect(),
                        ..Default::default()
                    });
                }
            };
        }
        take!(udp_exporter, "udp");
        if let Some(e) = &destination.udp_exporter
            && let Some(last) = destinations.last_mut()
        {
            last.templates = (e.template_refresh_packet, e.template_refresh_timeout);
        }
        take!(tcp_exporter, "tcp");
        take!(sctp_exporter, "sctp");
    }
    let Some(first) = destinations.first() else {
        return;
    };
    let mut refuse = |differ: bool, what: &str| {
        if differ {
            errors.push(format!(
                "exportingProcess: destinations with different {what} are not supported"
            ));
        }
    };
    refuse(
        destinations.iter().any(|d| d.protocol != first.protocol),
        "transport protocols",
    );
    refuse(
        destinations.iter().any(|d| d.version != first.version),
        "ipfixVersion values",
    );
    refuse(
        destinations.iter().any(|d| d.sources != first.sources),
        "sourceIPAddress values",
    );

    refuse(
        destinations.iter().any(|d| d.templates != first.templates),
        "template refresh values",
    );
    let (packets, timeout) = first.templates;
    if packets == Some(0) || timeout == Some(0) {
        errors.push("exportingProcess: a template refresh of 0 is not supported".to_string());
    }
    if first.protocol == "udp" {
        args.template_refresh_packets = packets;
        args.template_refresh_timeout = Some(timeout.unwrap_or(TEMPLATE_REFRESH_TIMEOUT));
    }

    let mut hosts = Vec::new();
    for d in &destinations {
        let [address] = d.addresses.as_slice() else {
            errors.push("exportingProcess: exactly one destinationIPAddress is supported".to_string());
            return;
        };
        if d.sources.len() > 1 {
            errors.push("exportingProcess: only one sourceIPAddress is supported".to_string());
            return;
        }
        let port = d.port.unwrap_or(IPFIX_PORT);
        if address.contains(':') {
            hosts.push(format!("[{address}]:{port}"));
        } else {
            hosts.push(format!("{address}:{port}"));
        }
    }
    warnings.overrides(args, "collector", "-n");
    args.collector = Some(hosts.join(","));
    warnings.overrides(args, "transport_protocol", "-P");
    args.transport_protocol = first.protocol.to_string();

    // A version that the file does not say is left to -v, and without -v it is the default of
    // the model and not the 5 of rsoftflowd.
    let given = args.from_command_line.iter().any(|id| id == "netflow_version");
    match first.version {
        Some(version @ (1 | 5 | 9 | 10)) => {
            warnings.overrides(args, "netflow_version", "-v");
            args.netflow_version = version.to_string();
        }
        Some(version) => errors.push(format!(
            "exportingProcess: ipfixVersion {version} is not supported"
        )),
        None if !given => args.netflow_version = IPFIX_VERSION.to_string(),
        None => {}
    }
    if let Some(source) = first.sources.first() {
        warnings.overrides(args, "exporter_ip", "-e");
        args.exporter_ip = Some(source.clone());
    }
    if let Some(mode) = &exporter.export_mode {
        warnings.overrides(args, "load_balance", "-l");
        args.load_balance = mode.ends_with("loadBalancing");
    }
}

/// Changes `args` as the Cache says: `maxFlows` is `-m`, and the timeouts are `-t`.
fn apply_cache(
    cache: &IpfixCache,
    args: &mut RsoftflowdArgs,
    warnings: &mut Warnings,
    errors: &mut Vec<String>,
) {
    // A timeoutCache expires flows by time only; a naturalCache also at the end of a TCP
    // connection, which is what tcp.rst and tcp.fin of -t do.
    let (max_flows, active, idle, natural) = if let Some(c) = &cache.timeout_cache {
        (c.max_flows, c.active_timeout, c.idle_timeout, false)
    } else if let Some(c) = &cache.natural_cache {
        (c.max_flows, c.active_timeout, c.idle_timeout, true)
    } else {
        return;
    };
    if let Some(max) = max_flows {
        warnings.overrides(args, "max_flows", "-m");
        if max == 0 {
            errors.push("cache: maxFlows of 0 is not supported".to_string());
        }
        args.max_flows = max;
    }

    let mut timeouts: Vec<(&str, i64)> = Vec::new();
    // The times of -t fit in an i32.
    let seconds = |time: u32| i64::from(time).min(i64::from(i32::MAX));
    if let Some(time) = active {
        // 0 is infinity, for activeTimeout as for maxlife.
        timeouts.push(("maxlife", seconds(time)));
    }
    match idle {
        // 0 is infinity: the flows fall to the general timeout, which cannot be 0.
        Some(0) => {
            timeouts.extend([("tcp", 0), ("udp", 0), ("icmp", 0)]);
            timeouts.push(("general", i64::from(i32::MAX)));
        }
        Some(time) => {
            for name in ["tcp", "udp", "icmp", "general"] {
                timeouts.push((name, seconds(time)));
            }
        }
        None => {}
    }
    if !natural {
        timeouts.extend([("tcp.rst", 0), ("tcp.fin", 0)]);
    }
    for (name, _) in &timeouts {
        let given = args
            .timeouts
            .iter()
            .any(|spec| spec.split_once('=').is_some_and(|(n, _)| n == *name));
        if given {
            warnings
                .0
                .push(format!("the configuration file overrides -t {name}"));
        }
    }
    // The last -t of a name wins.
    args.timeouts
        .extend(timeouts.iter().map(|(name, time)| format!("{name}={time}")));
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    /// The options after a cache of the type `kind` with `parameters`.
    fn cache(kind: &str, parameters: &str, options: &[&str]) -> (RsoftflowdArgs, Vec<String>) {
        let text = format!(r#"{{"name": "C", "{kind}": {{{parameters}}}}}"#);
        let cache: IpfixCache = serde_json::from_str(&text).unwrap();
        let mut args =
            RsoftflowdArgs::try_parse_from([&["rsoftflowd"], options].concat()).unwrap();
        let mut warnings = Warnings::default();
        apply_cache(&cache, &mut args, &mut warnings, &mut Vec::new());
        (args, warnings.0)
    }

    #[test]
    fn a_timeout_cache_does_not_end_flows_at_the_end_of_a_connection() {
        let (args, warnings) = cache(
            "timeoutCache",
            r#""maxFlows": 10, "activeTimeout": 60, "idleTimeout": 15"#,
            &["-t", "tcp.fin=5", "-t", "expint=1"],
        );
        assert_eq!(args.max_flows, 10);
        assert_eq!(
            args.timeouts[2..],
            [
                "maxlife=60",
                "tcp=15",
                "udp=15",
                "icmp=15",
                "general=15",
                "tcp.rst=0",
                "tcp.fin=0"
            ]
        );
        assert_eq!(warnings, ["the configuration file overrides -t tcp.fin"]);
    }

    #[test]
    fn a_natural_cache_keeps_the_tcp_timeouts_and_zero_is_infinity() {
        let (args, warnings) = cache(
            "naturalCache",
            r#""activeTimeout": 0, "idleTimeout": 0"#,
            &[],
        );
        assert_eq!(args.max_flows, 8192);
        assert_eq!(
            args.timeouts,
            ["maxlife=0", "tcp=0", "udp=0", "icmp=0", "general=2147483647"]
        );
        assert!(warnings.is_empty());
    }
}
