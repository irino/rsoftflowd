// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! Puts the settings of a configuration into the options of the command line.
//!
//! What the file says wins over the command line, with a warning.  What the file does not say
//! is left to the command line.

use super::generated::{
    Direction, Ipfix, IpfixCache, IpfixCacheFlowLookup, IpfixExportingProcess, IpfixObservationPoint,
};
use super::pipeline;
use crate::exporter::report::ReportOptions;
use crate::cache::layout::compile::{Layout, compile_cache};
use crate::opts::{InputOptions, RsoftflowdArgs};
use crate::wire::ip_udp_header_size;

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

/// The UDP collector of a Collecting Process is the input of -R.
fn apply_collector(
    config: &Ipfix,
    args: &mut RsoftflowdArgs,
    warnings: &mut Warnings,
    errors: &mut Vec<String>,
) {
    if config.collecting_process.is_empty() {
        return;
    }
    let collectors: Vec<_> = config
        .collecting_process
        .iter()
        .flat_map(|process| &process.udp_collector)
        .collect();
    let [collector] = collectors[..] else {
        errors.push("collectingProcess: exactly one udpCollector is supported".to_string());
        return;
    };
    if config
        .observation_point
        .iter()
        .any(|point| point.offline_file.is_some() || !point.if_name.is_empty())
    {
        errors.push(
            "collectingProcess: the observationPoint cannot have ifName or offlineFile too"
                .to_string(),
        );
        return;
    }
    warnings.overrides(args, "interface", "-i");
    warnings.overrides(args, "pcap_file", "-r");
    warnings.overrides(args, "recv_port", "-R");
    args.interface = None;
    args.pcap_file = None;
    // The port of IPFIX when localPort is not given (RFC 6728).
    args.recv_port = Some(collector.local_port.unwrap_or(4739));
    args.recv_buffer_size = Some(collector.receive_buffer_size_or_default());
}

/// `-i` of an `ifName`: it is "[idx:]interface", so a name with a colon needs an index
/// before it.
fn interface_spec(name: &str) -> String {
    if name.contains(':') {
        format!("0:{name}")
    } else {
        name.to_string()
    }
}

/// The settings of one Observation Point that change how its input is read.
fn apply_point(
    point: &IpfixObservationPoint,
    args: &mut RsoftflowdArgs,
    warnings: &mut Warnings,
    errors: &mut Vec<String>,
) {
    let file = point.offline_file.as_ref();
    let interface = point.if_name.first();
    if file.is_some() || interface.is_some() {
        warnings.overrides(args, "interface", "-i");
        warnings.overrides(args, "pcap_file", "-r");
        warnings.overrides(args, "recv_port", "-R");
        args.recv_port = None;
        args.pcap_file = file.cloned();
        args.interface = interface
            .filter(|_| file.is_none())
            .map(|name| interface_spec(name));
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
    if matches!(
        point.direction,
        Some(Direction::Ingress | Direction::Egress)
    ) {
        warnings.0.push(
            "observationPoint: direction is not supported yet, both directions are observed"
                .to_string(),
        );
    }
}

/// Changes `args` as the Observation Points that feed a Cache say: with one input as the
/// options do, with several in `args.inputs`.
fn apply_points(
    config: &Ipfix,
    path: &pipeline::Path,
    args: &mut RsoftflowdArgs,
    warnings: &mut Warnings,
    errors: &mut Vec<String>,
) {
    let points: Vec<&IpfixObservationPoint> = path
        .points
        .iter()
        .filter_map(|used| {
            config
                .observation_point
                .iter()
                .find(|p| p.name.as_deref() == Some(used.name.as_str()))
        })
        .collect();
    if let [point] = points.as_slice()
        && (point.offline_file.is_some() || point.if_name.len() < 2)
    {
        apply_point(point, args, warnings, errors);
        return;
    }
    let given = args.clone();
    let mut inputs = Vec::new();
    for (index, point) in points.iter().enumerate() {
        let mut of_point = given.clone();
        apply_point(point, &mut of_point, warnings, errors);
        let mut input = InputOptions {
            point: index,
            interface: None,
            pcap_file: None,
            no_promisc: of_point.no_promisc,
            capture_length: of_point.capture_length,
        };
        if let Some(file) = &point.offline_file {
            input.pcap_file = Some(file.clone());
            inputs.push(input);
        } else if point.if_name.is_empty() {
            errors.push(format!(
                "observationPoint \"{}\": ifName or offlineFile is needed when there are several inputs",
                path.points[index].name
            ));
        } else {
            for name in &point.if_name {
                inputs.push(InputOptions {
                    interface: Some(interface_spec(name)),
                    ..input.clone()
                });
            }
        }
    }
    let files = inputs.iter().filter(|i| i.pcap_file.is_some()).count();
    if files > 0 && files < inputs.len() {
        errors.push("observationPoint: offlineFile and ifName cannot be used together".to_string());
    }
    // What is looked at for the input as a whole is taken from the first one.
    if let Some(first) = inputs.first() {
        args.recv_port = None;
        args.interface = first.interface.clone();
        args.pcap_file = first.pcap_file.clone();
        args.no_promisc = first.no_promisc;
        args.capture_length = first.capture_length;
    }
    args.inputs = inputs;
}

/// Changes `args` as `config` says.
pub fn apply(config: &Ipfix, args: &mut RsoftflowdArgs) -> Result<Vec<String>, Vec<String>> {
    let mut warnings = Warnings::default();
    let mut errors = Vec::new();
    let path = pipeline::resolve(config)?;
    apply_points(config, &path, args, &mut warnings, &mut errors);
    apply_collector(config, args, &mut warnings, &mut errors);
    // Each Cache, and each of its Exporting Processes, changes its own copy of the options,
    // so that what one says is not seen by the next.
    let observed = args.clone();
    let mut caches = Vec::new();
    for cache_path in &path.caches {
        let mut of_cache = observed.clone();
        apply_path(config, cache_path, &mut of_cache, &mut warnings, &mut errors);
        let several_of_a_point = path.points.iter().any(|point| {
            point
                .selection_processes
                .iter()
                .filter(|name| cache_path.selection_processes.contains(name))
                .count()
                > 1
        });
        if several_of_a_point {
            warnings.0.push(format!(
                "cache \"{}\": a packet that several of its Selection Processes select is counted once for each",
                cache_path.name
            ));
        }
        caches.push(of_cache);
    }
    let mut caches = caches.into_iter();
    if let Some(first) = caches.next() {
        *args = first;
        args.more_caches = caches.collect();
    }
    // The same text can come from several Exporting Processes.
    let mut seen = std::collections::HashSet::new();
    warnings.0.retain(|w| seen.insert(w.clone()));
    seen.clear();
    errors.retain(|e| seen.insert(e.clone()));
    if errors.is_empty() {
        Ok(warnings.0)
    } else {
        Err(errors)
    }
}

/// The options of one Cache and of its Exporting Processes.
fn apply_path(
    config: &Ipfix,
    path: &pipeline::CachePath,
    args: &mut RsoftflowdArgs,
    warnings: &mut Warnings,
    errors: &mut Vec<String>,
) {
    let cache = config
        .cache
        .iter()
        .find(|c| c.name.as_ref() == Some(&path.name));
    // The options of an Exporting Process do not depend on the Cache.
    let base = args.clone();
    if let Some(cache) = cache {
        apply_cache(cache, args, warnings, errors);
    }
    if path.exporting_processes.is_empty() {
        // Nothing is sent, so that -n is not used and -v only sets the preset Layout.
        args.discard = true;
        args.collector = None;
        args.netflow_version = "10".to_string();
        return;
    }
    for (index, name) in path.exporting_processes.iter().enumerate() {
        let Some(exporter) = config
            .exporting_process
            .iter()
            .find(|e| e.name.as_ref() == Some(name))
        else {
            continue;
        };
        if path.exporting_processes.len() > 1 && exporter.destination.is_empty() {
            errors.push(format!(
                "exportingProcess \"{name}\": a destination is needed"
            ));
        }
        if index == 0 {
            apply_exporter(exporter, args, warnings, errors);
        } else {
            let mut more = base.clone();
            apply_exporter(exporter, &mut more, warnings, errors);
            args.more_exporters.push(more);
        }
    }
}

/// The Layout of each Cache on a path, as it was checked by `check_layout()`; `None` for a
/// Cache without `cacheLayout`.
pub fn path_layouts(config: &Ipfix) -> Vec<Option<Layout>> {
    let Ok(path) = pipeline::resolve(config) else {
        return Vec::new();
    };
    path.caches
        .iter()
        .map(|cache_path| {
            let cache = config
                .cache
                .iter()
                .find(|c| c.name.as_ref() == Some(&cache_path.name))?;
            compile_cache(cache)?.ok()
        })
        .collect()
}

/// `splitSharedInformationElements`, or its default, of each Exporting Process of each Cache.
pub fn path_splits(config: &Ipfix) -> Vec<Vec<bool>> {
    let Ok(path) = pipeline::resolve(config) else {
        return Vec::new();
    };
    let split = |name: &String| {
        config
            .exporting_process
            .iter()
            .find(|e| e.name.as_ref() == Some(name))
            .is_none_or(|e| e.split_shared_information_elements_or_default())
    };
    path.caches
        .iter()
        .map(|cache| cache.exporting_processes.iter().map(split).collect())
        .collect()
}

/// Checks the Layout of the Cache on the path against the options, after `apply()`: what a Layout
/// cannot do with them is an error, and what it does not use is warned about.  Nothing is checked
/// for a Cache without a `cacheLayout`, but that it has one Exporting Process only.
pub fn check_layout(config: &Ipfix, args: &RsoftflowdArgs) -> Result<Vec<String>, Vec<String>> {
    let path = pipeline::resolve(config)?;
    let mut warnings: Vec<String> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let caches = std::iter::once(args).chain(&args.more_caches);
    for (cache_path, args) in path.caches.iter().zip(caches) {
        let several = path.caches.len() > 1 || cache_path.exporting_processes.len() > 1;
        match check_cache_layout(config, cache_path, several, args) {
            Ok(more) => warnings.extend(more),
            Err(more) => errors.extend(more),
        }
    }
    let mut seen = std::collections::HashSet::new();
    warnings.retain(|w| seen.insert(w.clone()));
    seen.clear();
    errors.retain(|e| seen.insert(e.clone()));
    if errors.is_empty() {
        Ok(warnings)
    } else {
        Err(errors)
    }
}

/// A Packet Report has a `digestHashValue` for each digest Hash Function of its Selection
/// Sequence (RFC 5476 section 6.4.1), and only a Packet Report has them.
fn check_digests(config: &Ipfix, path: &pipeline::CachePath, cache: &IpfixCache) -> Vec<String> {
    let fields = cache
        .immediate_cache
        .as_ref()
        .and_then(|c| c.cache_layout.as_ref())
        .map_or(0, |layout| {
            layout
                .cache_field
                .iter()
                .filter(|f| {
                    f.ie_id == Some(326) || f.ie_name.as_deref() == Some("digestHashValue")
                })
                .count()
        });
    let mut errors = Vec::new();
    for name in &path.selection_processes {
        let digests = config
            .selection_process
            .iter()
            .filter(|p| p.name.as_ref() == Some(name))
            .flat_map(|p| &p.selector)
            .filter(|s| {
                s.filter_hash
                    .as_ref()
                    .is_some_and(|h| h.digest_output == Some(true))
            })
            .count();
        if digests != fields {
            errors.push(format!(
                "cache \"{}\": selectionProcess \"{name}\" has {digests} digestOutput, so an immediateCache with as many digestHashValue fields is needed (the Cache has {fields})",
                path.name
            ));
        }
    }
    errors
}

fn check_cache_layout(
    config: &Ipfix,
    path: &pipeline::CachePath,
    several: bool,
    args: &RsoftflowdArgs,
) -> Result<Vec<String>, Vec<String>> {
    let Some(cache) = config
        .cache
        .iter()
        .find(|c| c.name.as_ref() == Some(&path.name))
    else {
        return Ok(Vec::new());
    };
    let digest_errors = check_digests(config, path, cache);
    if !digest_errors.is_empty() {
        return Err(digest_errors);
    }
    let Some(compiled) = compile_cache(cache) else {
        if cache.immediate_cache.is_some() || cache.permanent_cache.is_some() {
            return Err(vec![
                "cache: an immediateCache or a permanentCache needs a cacheLayout".to_string(),
            ]);
        }
        if several {
            return Err(vec![
                "cache: more than one cache or exportingProcess needs a cacheLayout".to_string(),
            ]);
        }
        return Ok(Vec::new());
    };
    let layout = compiled?;
    let mut warnings = Vec::new();
    if layout.immediate && !layout.fields.iter().any(|f| f.ie.id == 301) {
        warnings.push(format!(
            "cache \"{}\": without selectionSequenceId its records are not PSAMP Packet Reports (RFC 5476 section 6.4.1)",
            path.name
        ));
    }
    let mut errors = Vec::new();
    for exporter in std::iter::once(args).chain(&args.more_exporters) {
        match exporter.netflow_version.as_str() {
            "1" | "5" | "9" | "10" | "ntopng" => {}
            version => errors.push(format!(
                "cache: a cacheLayout needs NetFlow v1, v5, v9, IPFIX (ipfixVersion 10) or ntopng, not {version}"
            )),
        }
    }

    if args.use_thread {
        errors.push("cache: -M cannot be used with a cacheLayout yet".to_string());
    }

    if !errors.is_empty() {
        return Err(errors);
    }
    let given = |id: &str| args.from_command_line.iter().any(|g| g == id);
    // What the Layout itself accepts but says is not as it should be (a Reverse field in a
    // unidirectional Layout).
    let mut warnings = layout.warnings;
    for (id, option) in [
        ("track_level", "-T"),
        ("bidirection", "-b"),
        ("time_format", "-A"),
    ] {
        if given(id) {
            warnings.push(format!("{option} is ignored with a cacheLayout"));
        }
    }
    Ok(warnings)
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
    extended_version: Option<String>,
    sources: Vec<String>,
    /// `templateRefreshPacket` and `templateRefreshTimeout`, of UDP only.
    templates: (Option<u32>, Option<u32>),
    max_packet_size: Option<u16>,
    send_buffer_size: Option<u32>,
    rate_limit: Option<u32>,
}

/// Changes `args` as the destinations of the Exporting Process say.  rsoftflowd has one
/// protocol, one version and one source address for all destinations.
fn apply_exporter(
    exporter: &IpfixExportingProcess,
    args: &mut RsoftflowdArgs,
    warnings: &mut Warnings,
    errors: &mut Vec<String>,
) {
    apply_options(exporter, &mut args.report_options, errors);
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
                        extended_version: e.extended_version.clone(),
                        sources: e.source_ipaddress.iter().cloned().collect(),
                        send_buffer_size: e.send_buffer_size,
                        rate_limit: e.rate_limit,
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
            last.max_packet_size = e.max_packet_size;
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
        destinations
            .iter()
            .any(|d| d.extended_version != first.extended_version),
        "extendedVersion values",
    );
    refuse(
        destinations.iter().any(|d| d.sources != first.sources),
        "sourceIPAddress values",
    );

    refuse(
        destinations.iter().any(|d| d.templates != first.templates),
        "template refresh values",
    );
    refuse(
        destinations
            .iter()
            .any(|d| d.max_packet_size != first.max_packet_size),
        "maxPacketSize values",
    );
    refuse(
        destinations
            .iter()
            .any(|d| d.send_buffer_size != first.send_buffer_size),
        "sendBufferSize values",
    );
    args.send_buffer_size = first.send_buffer_size;
    refuse(
        destinations.iter().any(|d| d.rate_limit != first.rate_limit),
        "rateLimit values",
    );
    if first.rate_limit == Some(0) {
        errors.push("exportingProcess: rateLimit 0 lets nothing be exported".to_string());
    }
    args.rate_limit = first.rate_limit;
    let (packets, timeout) = first.templates;
    if packets == Some(0) || timeout == Some(0) {
        errors.push("exportingProcess: a template refresh of 0 is not supported".to_string());
    }
    if first.protocol == "udp" {
        if packets.is_some() {
            warnings.overrides(
                args,
                "template_refresh_packets",
                "--template-refresh-packets",
            );
            args.template_refresh_packets = packets;
        }
        if timeout.is_some() {
            warnings.overrides(
                args,
                "template_refresh_timeout",
                "--template-refresh-seconds",
            );
            args.template_refresh_timeout = timeout;
        } else if args.template_refresh_timeout.is_none() {
            args.template_refresh_timeout = Some(TEMPLATE_REFRESH_TIMEOUT);
        }
        // 0 is the same as not given.
        let version = first
            .version
            .map_or_else(|| args.netflow_version.clone(), |v| v.to_string());
        if matches!(version.as_str(), "1" | "5") {
            args.max_packet_size = first.max_packet_size;
        } else if let Some(mps) = first.max_packet_size.filter(|&mps| mps > 0) {
            let is_ipv6 = first.addresses.first().is_some_and(|a| a.contains(':'));
            let l4_size = usize::from(mps).saturating_sub(ip_udp_header_size(is_ipv6));
            warnings.overrides(args, "max_l4_payload_size", "--max-l4-payload-size");
            args.max_l4_payload_size = Some(l4_size as u32);
        }
    }

    let mut hosts = Vec::new();
    for d in &destinations {
        let [address] = d.addresses.as_slice() else {
            errors.push(
                "exportingProcess: exactly one destinationIPAddress is supported".to_string(),
            );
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
    let given = args
        .from_command_line
        .iter()
        .any(|id| id == "netflow_version");
    match first.version {
        Some(0) => match first.extended_version.as_deref().unwrap_or("ntopng") {
            "ntopng" => {
                {
                    warnings.overrides(args, "netflow_version", "-v");
                    args.netflow_version = "ntopng".to_string();
                }
            }
            extended => errors.push(format!(
                "exportingProcess: extendedVersion {extended} is not supported"
            )),
        },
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
        args.fallback = mode.ends_with("fallback");
        // The errors of a queued message are not seen.
        if args.fallback && args.rate_limit.is_some() {
            errors.push(
                "exportingProcess: exportMode fallback with rateLimit is not supported".to_string(),
            );
        }
        if args.fallback && args.transport_protocol.eq_ignore_ascii_case("udp") {
            warnings.0.push(
                "exportingProcess: fallback over UDP cannot notice a Collector that drops in silence, and sends to several destinations after a failure"
                    .to_string(),
            );
        }
        if args.fallback && args.netflow_version == "ntopng" {
            errors.push("exportingProcess: fallback is not supported with ntopng".to_string());
        }
    }
}

/// The `options` of an Exporting Process (RFC 6728 section 4.4.4): the PSAMP Reports.
fn apply_options(
    exporter: &IpfixExportingProcess,
    report: &mut ReportOptions,
    errors: &mut Vec<String>,
) {
    *report = ReportOptions::default();
    let mut seen = Vec::new();
    for options in &exporter.options {
        report.configured = true;
        let options_type = options.options_type.as_deref().unwrap_or_default();
        let kind = options_type
            .strip_prefix("ietf-ipfix-psamp:")
            .unwrap_or(options_type);
        if seen.contains(&kind) {
            errors.push(format!(
                "exportingProcess: optionsType \"{kind}\" is there twice"
            ));
        }
        seen.push(kind);
        match (kind, options.options_timeout) {
            ("selectionSequence", timeout) => report.sequence_ms = timeout.unwrap_or(0),
            ("selectionStatistics", Some(0)) => errors.push(
                "exportingProcess: the selectionStatistics are sent periodically: optionsTimeout 0 is not supported"
                    .to_string(),
            ),
            ("selectionStatistics", timeout) => {
                report.statistics_ms = timeout.unwrap_or(report.statistics_ms);
            }
            ("accuracy", timeout) => report.accuracy_ms = Some(timeout.unwrap_or(0)),
            _ => errors.push(format!(
                "exportingProcess: optionsType \"{kind}\" is not supported"
            )),
        }
    }
}

/// Changes `args` as the Cache says: `maxFlows` is `-m`, and the timeouts are `-t`.
fn apply_cache(
    cache: &IpfixCache,
    args: &mut RsoftflowdArgs,
    warnings: &mut Warnings,
    errors: &mut Vec<String>,
) {
    if let Some(lookup) = &cache.flow_lookup {
        warnings.overrides(args, "flow_lookup", "--flow-lookup");
        args.flow_lookup = match lookup {
            IpfixCacheFlowLookup::Tree => "tree",
            IpfixCacheFlowLookup::HashTree => "hash-tree",
            IpfixCacheFlowLookup::Hash => "hash",
        }
        .to_string();
    }

    // A timeoutCache expires flows by time only; a naturalCache also at the end of a TCP
    // connection, which is what tcp.rst and tcp.fin of -t do.
    let (max_flows, active, idle, natural) = if let Some(c) = &cache.timeout_cache {
        (c.max_flows, c.active_timeout, c.idle_timeout, false)
    } else if let Some(c) = &cache.natural_cache {
        (c.max_flows, c.active_timeout, c.idle_timeout, true)
    } else if let Some(c) = &cache.permanent_cache {
        (c.max_flows, None, None, true)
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
        let mut args = RsoftflowdArgs::try_parse_from([&["rsoftflowd"], options].concat()).unwrap();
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
            [
                "maxlife=0",
                "tcp=0",
                "udp=0",
                "icmp=0",
                "general=2147483647"
            ]
        );
        assert!(warnings.is_empty());
    }

    const WITH_LAYOUT: &str = r#"{
      "observationPoint": [{"name": "P", "observationDomainId": 1, "ifName": ["eth0"],
         "selectionProcess": ["S"]}],
      "selectionProcess": [{"name": "S",
         "selector": [{"name": "all", "selectAll": [null]}], "cache": "C"}],
      "cache": [{"name": "C", "timeoutCache": {"maxFlows": 100,
          "cacheLayout": {"direction": "unidirectional", "cacheField": [
            {"name": "A", "ieName": "sourceIPv4Address", "isFlowKey": [null]},
            {"name": "B", "ieName": "octetDeltaCount"}]}},
         "exportingProcess": ["E"]}],
      "exportingProcess": [{"name": "E", "destination": [{"name": "D",
         "udpExporter": {"destinationIPAddress": "127.0.0.1"}}]}]
    }"#;

    /// What `check_layout()` says after `apply()` for the options.
    fn layout_check(config: &str, options: &[&str]) -> Result<Vec<String>, Vec<String>> {
        let config: Ipfix = serde_json::from_str(config).unwrap();
        let mut args = RsoftflowdArgs::try_parse_from([&["rsoftflowd"], options].concat()).unwrap();
        // The ids of the options that are given, as `parse_daemon_args_or_exit()` collects them.
        args.from_command_line = [
            ("-v", "netflow_version"),
            ("-T", "track_level"),
            ("-b", "bidirection"),
            ("-A", "time_format"),
            ("--flow-lookup", "flow_lookup"),
        ]
        .iter()
        .filter(|(option, _)| options.contains(option))
        .map(|(_, id)| id.to_string())
        .collect();
        apply(&config, &mut args).unwrap();
        check_layout(&config, &args)
    }

    #[test]
    fn a_cache_layout_is_exported_with_ipfix_unless_the_file_or_v_says_otherwise() {
        assert_eq!(layout_check(WITH_LAYOUT, &[]), Ok(vec![]));
        let v9 = WITH_LAYOUT.replace(
            "\"udpExporter\": {",
            "\"udpExporter\": {\"ipfixVersion\": 9, ",
        );
        assert_eq!(layout_check(&v9, &[]), Ok(vec![]));
        let v5 = WITH_LAYOUT.replace(
            "\"udpExporter\": {",
            "\"udpExporter\": {\"ipfixVersion\": 5, ",
        );
        assert_eq!(layout_check(&v5, &[]), Ok(vec![]));
        let errors = layout_check(WITH_LAYOUT, &["-v", "psamp"]).unwrap_err();
        assert!(errors[0].contains("psamp"), "{errors:?}");
    }

    #[test]
    fn flow_lookup_of_the_cache_is_the_one_of_the_table() {
        let text = WITH_LAYOUT.replacen(
            r#""timeoutCache""#,
            r#""flowLookup": "hash", "timeoutCache""#,
            1,
        );
        assert_ne!(text, WITH_LAYOUT);
        let config: Ipfix = serde_json::from_str(&text).unwrap();
        let mut args = RsoftflowdArgs::try_parse_from(["rsoftflowd"]).unwrap();
        apply(&config, &mut args).unwrap();
        assert_eq!(args.flow_lookup, "hash");
    }

    #[test]
    fn the_options_that_a_cache_layout_does_not_use_are_warned_about_when_given() {
        let warnings = layout_check(
            WITH_LAYOUT,
            &["-T", "port", "-b", "-A", "sec", "--flow-lookup", "hash"],
        )
        .unwrap();
        assert_eq!(
            warnings,
            [
                "-T is ignored with a cacheLayout",
                "-b is ignored with a cacheLayout",
                "-A is ignored with a cacheLayout"
            ]
        );
    }

    #[test]
    fn a_reverse_field_in_a_unidirectional_layout_is_warned_about_and_is_not_an_error() {
        let reverse = WITH_LAYOUT.replace(
            r#"{"name": "B", "ieName": "octetDeltaCount"}"#,
            r#"{"name": "B", "ieName": "octetDeltaCount"},
            {"name": "R", "ieName": "octetDeltaCount", "ieEnterpriseNumber": 29305}"#,
        );
        let warnings = layout_check(&reverse, &[]).unwrap();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("cacheField \"R\"") && warnings[0].contains("always 0"),
            "{warnings:?}"
        );
        // The same Layout is bidirectional: there is nothing to warn about, and the key has to be
        // the pair of the source and the destination.
        let bidirectional = reverse.replace("\"unidirectional\"", "\"bidirectional\"");
        let errors = layout_check(&bidirectional, &[]).unwrap_err();
        assert!(
            errors[0].contains("needs destinationIPv4Address as a flow key in a bidirectional"),
            "{errors:?}"
        );
    }

    #[test]
    fn a_cache_layout_cannot_be_used_with_the_export_thread() {
        let errors = layout_check(WITH_LAYOUT, &["-M"]).unwrap_err();
        assert!(errors[0].contains("-M"), "{errors:?}");
    }

    #[test]
    fn a_cache_without_a_cache_layout_is_not_checked() {
        let plain = WITH_LAYOUT.replace(
            r#""cacheLayout": {"direction": "unidirectional", "cacheField": [
            {"name": "A", "ieName": "sourceIPv4Address", "isFlowKey": [null]},
            {"name": "B", "ieName": "octetDeltaCount"}]}"#,
            r#""idleTimeout": 10"#,
        );
        assert_eq!(layout_check(&plain, &["-v", "5", "-b", "-M"]), Ok(vec![]));
        let config: Ipfix = serde_json::from_str(&plain).unwrap();
        assert!(path_layouts(&config)[0].is_none());
        let config: Ipfix = serde_json::from_str(WITH_LAYOUT).unwrap();
        assert_eq!(path_layouts(&config)[0].as_ref().unwrap().fields.len(), 2);
    }

    #[test]
    fn extended_version_selects_ntopng_or_refuses_invalid_configurations() {
        let with = |leaves: &str| {
            let text = WITH_LAYOUT.replace(
                r#""destinationIPAddress": "127.0.0.1""#,
                &format!(r#""destinationIPAddress": "127.0.0.1"{leaves}"#),
            );
            let config: Ipfix = serde_json::from_str(&text).unwrap();
            let mut args = RsoftflowdArgs::try_parse_from(["rsoftflowd"]).unwrap();
            apply(&config, &mut args).map(|_| args.netflow_version)
        };

        for leaves in [
            r#", "ipfixVersion": 0"#,
            r#", "ipfixVersion": 0, "rsoftflowd:extendedVersion": "ntopng""#,
        ] {
            assert_eq!(with(leaves), Ok("ntopng".to_string()), "{leaves}");
        }

        let unknown =
            with(r#", "ipfixVersion": 0, "rsoftflowd:extendedVersion": "other""#).unwrap_err();
        assert!(unknown[0].contains("extendedVersion other"), "{unknown:?}");

        let differ = WITH_LAYOUT.replace(
            r#""udpExporter": {"destinationIPAddress": "127.0.0.1"}}]"#,
            r#""udpExporter": {"destinationIPAddress": "127.0.0.1", "ipfixVersion": 0, "rsoftflowd:extendedVersion": "ntopng"}},
               {"name": "D2", "udpExporter": {"destinationIPAddress": "127.0.0.2", "ipfixVersion": 0, "rsoftflowd:extendedVersion": "other"}}]"#,
        );
        let config: Ipfix = serde_json::from_str(&differ).unwrap();
        let mut args = RsoftflowdArgs::try_parse_from(["rsoftflowd"]).unwrap();
        let errors = apply(&config, &mut args).unwrap_err();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("different extendedVersion values")),
            "{errors:?}"
        );
    }

    /// `WITH_LAYOUT` with a second Exporting Process of NetFlow v9 over TCP.
    fn with_two_exporters() -> String {
        WITH_LAYOUT
            .replace(
                r#""exportingProcess": ["E"]"#,
                r#""exportingProcess": ["E", "F"]"#,
            )
            .replace(
                r#""exportingProcess": [{"name": "E","#,
                r#""exportingProcess": [{"name": "F", "destination": [{"name": "D",
                    "tcpExporter": {"destinationIPAddress": "127.0.0.2",
                        "destinationPort": 9995, "ipfixVersion": 9}}]},
                  {"name": "E","#,
            )
    }

    #[test]
    fn each_exporting_process_of_a_cache_has_its_own_options() {
        let config: Ipfix = serde_json::from_str(&with_two_exporters()).unwrap();
        let mut args = RsoftflowdArgs::try_parse_from(["rsoftflowd"]).unwrap();
        apply(&config, &mut args).unwrap();
        // In the order of the references of the Cache, not that of the list of processes.
        assert_eq!(args.collector.as_deref(), Some("127.0.0.1:4739"));
        assert_eq!(args.transport_protocol, "udp");
        assert_eq!(args.netflow_version, "10");
        let [more] = args.more_exporters.as_slice() else {
            panic!("{:?}", args.more_exporters);
        };
        assert_eq!(more.collector.as_deref(), Some("127.0.0.2:9995"));
        assert_eq!(more.transport_protocol, "tcp");
        assert_eq!(more.netflow_version, "9");
        assert_eq!(path_splits(&config), [[true, true]]);
        assert!(pipeline::resolve(&config).unwrap().unused.is_empty());
        assert_eq!(check_layout(&config, &args), Ok(vec![]));
    }

    #[test]
    fn the_options_of_an_exporting_process_set_the_intervals_of_the_reports() {
        let of = |options: &str| {
            let json = format!(r#"{{"name": "E", "options": [{options}]}}"#);
            let exporter = serde_json::from_str(&json).unwrap();
            let (mut report, mut errors) = (ReportOptions::default(), Vec::new());
            apply_options(&exporter, &mut report, &mut errors);
            (report, errors)
        };
        let (report, errors) = of(
            r#"{"name": "a", "optionsType": "selectionSequence", "optionsTimeout": 5},
               {"name": "b", "optionsType": "ietf-ipfix-psamp:selectionStatistics",
                "optionsTimeout": 7}"#,
        );
        assert_eq!((report.sequence_ms, report.statistics_ms), (5, 7));
        assert!(errors.is_empty(), "{errors:?}");
        for refused in [
            r#"{"name": "a", "optionsType": "selectionStatistics", "optionsTimeout": 0}"#,
            r#"{"name": "a", "optionsType": "meteringStatistics"}"#,
            r#"{"name": "a", "optionsType": "selectionSequence"},
               {"name": "b", "optionsType": "selectionSequence"}"#,
        ] {
            assert_eq!(of(refused).1.len(), 1, "{refused}");
        }
    }

    #[test]
    fn send_buffer_size_is_that_of_the_exporting_process() {
        let text = WITH_LAYOUT.replace(
            r#""destinationIPAddress": "127.0.0.1""#,
            r#""destinationIPAddress": "127.0.0.1", "sendBufferSize": 262144, "rateLimit": 1000000"#,
        );
        let config: Ipfix = serde_json::from_str(&text).unwrap();
        let mut args = RsoftflowdArgs::try_parse_from(["rsoftflowd"]).unwrap();
        apply(&config, &mut args).unwrap();
        assert_eq!(args.send_buffer_size, Some(262_144));
        assert_eq!(args.rate_limit, Some(1_000_000));
    }

    #[test]
    fn several_exporting_processes_need_a_cache_layout() {
        let plain = with_two_exporters().replace(
            r#""cacheLayout": {"direction": "unidirectional", "cacheField": [
            {"name": "A", "ieName": "sourceIPv4Address", "isFlowKey": [null]},
            {"name": "B", "ieName": "octetDeltaCount"}]}"#,
            r#""idleTimeout": 10"#,
        );
        let errors = layout_check(&plain, &[]).unwrap_err();
        assert!(errors[0].contains("needs a cacheLayout"), "{errors:?}");
    }

    #[test]
    fn a_cache_layout_accepts_ntopng_from_ipfix_version_0() {
        let ntopng = WITH_LAYOUT.replace(
            r#""udpExporter": {"#,
            r#""udpExporter": {"ipfixVersion": 0, "#,
        );
        assert_eq!(layout_check(&ntopng, &[]), Ok(vec![]));
    }
}
