// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2002 Damien Miller <djm@mindrot.org>
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

#![forbid(unsafe_code)]
use rsoftflowd::exporter::report::{Report, ReportOptions, Sequence, SequenceCounters};
use rsoftflowd::flow::flow_table_report;
use std::io::Write;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::os::unix::net::UnixListener;
use std::sync::atomic::Ordering;
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rsoftflowd::cache::layout::compile::Layout;
use rsoftflowd::cache::run::{LayoutRun, LayoutRunEncoder};
use rsoftflowd::capture::{
    CaptureStart, FileSource, PacketEvent, RawPacket, count_selections, interface_mac, layout_cb,
    setup_packet_capture, spawn_psamp_receiver,
};
use rsoftflowd::cli_errors::{
    load_config_or_exit, parse_daemon_args_or_exit, validate_exporter_options, validate_options,
};
use rsoftflowd::common::{FlowLookupMode, FlowTrackParameters, TimeVal, TrackLevel, cpu_clock};
use rsoftflowd::control::{ControlCommand, bind_control_socket, render_help, spawn_control_server};
use rsoftflowd::daemon_setup::{
    GRACEFUL_SHUTDOWN, HUP_RECEIVED, USR1_RECEIVED, drop_privileges, register_signals,
};
use rsoftflowd::expire::*;
use rsoftflowd::exporter::NetflowTarget;
use rsoftflowd::exporter::export_common::IPFIX_SOFTFLOWD_MIN_L4_PAYLOAD_SIZE;
use rsoftflowd::exporter::export_common::ipfix_set_template_initial_count;
use rsoftflowd::exporter::export_common::ipfix_set_template_refresh;
use rsoftflowd::exporter::export_common::{
    IPFIX_DEFAULT_TEMPLATE_INTERVAL, IPFIX_SOFTFLOWD_MAX_L4_PAYLOAD_SIZE,
};
use rsoftflowd::exporter::export_common::{
    IPFIX_DEFAULT_TEMPLATE_TIMEOUT, ipfix_set_idle_templates,
};
use rsoftflowd::exporter::layout::{LayoutClock, TemplateSettings};
use rsoftflowd::exporter::process::{ExportState, ExportingProcess};
use rsoftflowd::exporter::psamp::send_psamp_idle_template;
use rsoftflowd::format::format_ethermac;
use rsoftflowd::netsock::setup_export_targets;
use rsoftflowd::observation_point::{MergedFiles, SharedPcapStats};
use rsoftflowd::opts::InputOptions;
use rsoftflowd::opts::{
    RsoftflowdArgs, apply_timeouts, parse_boot_time_reinit, parse_interface_spec, parse_mac_address,
};
use rsoftflowd::packet_parser::ParsedPacket;
use rsoftflowd::selector::SelectionProcess;
use rsoftflowd::stats::{
    load_protocol_names, render_layout_statistics_body, render_timeouts, with_header,
};
use rsoftflowd::usage::die_usage;

fn init_tracker(args: &RsoftflowdArgs) -> (TrackLevel, libc::clock_t, u16, FlowTrackParameters) {
    let track_level = TrackLevel::from_name(&args.track_level)
        .expect("Invalid track level specified. Choose ip, proto, full, vlan, or ether");

    let boottime = cpu_clock();

    let (user_ifidx, capture_dev) = if let Some(ref if_spec) = args.interface {
        let (idx, name) = parse_interface_spec(if_spec);
        if name.is_empty() {
            die_usage("Wrong interface is specified.\n\n");
        }
        (idx, Some(name))
    } else {
        (0, None)
    };

    // As C (user_ifindex_flag): an index given with "idx:interface" is used as it is, also when
    // it is 0 or not a valid index; the index of the interface is looked up only without it.
    let user_ifidx_given = args
        .interface
        .as_deref()
        .is_some_and(|spec| spec.contains(':'));
    let if_index = if user_ifidx_given {
        user_ifidx
    } else if let Some(ref dev) = capture_dev {
        nix::net::if_::if_nametoindex(dev.as_str()).unwrap_or(1) as u16
    } else {
        0
    };

    if args.debug
        && let Some(ref dev) = capture_dev
    {
        eprintln!("Using {} (idx: {})", dev, if_index);
    }

    let mut param = FlowTrackParameters {
        max_flows: args.max_flows,
        ..Default::default()
    };
    param.track_level = track_level;
    param.sample_rate = if args.sampling_rate < 2 {
        0
    } else {
        args.sampling_rate
    };
    // The interface, or the file name with -r (as the C version does).
    if let Some(ref ifname) = capture_dev {
        param.interface_name = ifname.clone();
    } else if let Some(ref file) = args.pcap_file {
        param.interface_name = file.clone();
    }
    param.exporter_addrs = resolve_exporter_addrs(args);
    if let Err(msg) = apply_timeouts(&mut param, &args.timeouts) {
        // C: the message of the "general" timeout is written without the usage.
        if msg.contains("must be greater than zero") {
            eprintln!("{msg}");
            std::process::exit(1);
        }
        die_usage(&format!("{msg}\n"));
    }

    if let Some(mode) = FlowLookupMode::from_name(&args.flow_lookup) {
        param.flow_lookup = mode;
    } else {
        die_usage("Invalid flow lookup mode\n\n");
    }

    if let Some(ref mac_str) = args.direction_mac {
        if let Some(mac) = parse_mac_address(mac_str) {
            param.direction_mac = Some(mac);
            param.direction_mac_set = true;
        } else {
            eprintln!("Invalid MAC address {mac_str}");
            std::process::exit(1);
        }
    }

    param.bidirection = args.bidirection;
    param.gauge_clock = args.gauge_clock;
    param.max_num_label = args.max_num_label.unwrap_or(0) as u8;
    param.include_mpls_octets = args.mpls_octets != "exclude";
    if let Some(ref format) = args.time_format {
        param.time_format = match format.as_str() {
            "sec" => b's',
            "milli" => b'm',
            "micro" => b'M',
            "nano" => b'n',
            _ => b's',
        };
    }
    if let Some(ref boot_reinit) = args.boot_time_reinit {
        match parse_boot_time_reinit(boot_reinit) {
            Ok(v) => {
                param.boot_time_reinit = v;
                // C shows it only when -D comes before -I on the command line.
                if args.debug {
                    eprintln!("boot_time_reinit is {v} seconds.");
                }
            }
            Err(msg) => die_usage(&format!("{msg}\n")),
        }
    }

    param.adjust_time = args.adjust_time;
    param.use_thread = args.use_thread;

    (track_level, boottime, if_index, param)
}

/// The addresses of `-e`.
///
/// C: getaddrinfo(); a name is resolved to all of its addresses (IPv4 and IPv6), and an error
/// is written and the program goes on.
fn resolve_exporter_addrs(args: &RsoftflowdArgs) -> Vec<SocketAddr> {
    let Some(ref exp_ip_str) = args.exporter_ip else {
        return Vec::new();
    };
    let resolved: Vec<SocketAddr> = match exp_ip_str.parse::<IpAddr>() {
        Ok(ip) => vec![SocketAddr::new(ip, 0)],
        Err(_) => (exp_ip_str.as_str(), 0u16)
            .to_socket_addrs()
            .map(|addrs| addrs.collect())
            .unwrap_or_default(),
    };
    if resolved.is_empty() {
        eprintln!("getaddrinfo: Name or service not known");
    }
    resolved
}

/// The version number of `-v`.
fn export_version(args: &RsoftflowdArgs) -> u32 {
    match args.netflow_version.to_lowercase().as_str() {
        "ntopng" => 0x7fff0001,
        "psamp" => 10,
        _ => args.netflow_version.parse::<u32>().unwrap_or(5),
    }
}

/// The Template settings of an Exporting Process after the first one, which has those of the
/// whole program.
fn template_settings(args: &RsoftflowdArgs) -> TemplateSettings {
    let udp = args.transport_protocol.eq_ignore_ascii_case("udp");
    TemplateSettings {
        refresh_packets: args
            .template_refresh_packets
            .map_or(IPFIX_DEFAULT_TEMPLATE_INTERVAL, |packets| {
                i32::try_from(packets).unwrap_or(i32::MAX)
            }),
        refresh_seconds: args
            .template_refresh_timeout
            .unwrap_or(IPFIX_DEFAULT_TEMPLATE_TIMEOUT),
        initial_count: if udp {
            args.template_initial_count.unwrap_or(1)
        } else {
            1
        },
        idle: udp && args.pcap_file.is_none(),
    }
}

/// The flow table of one Cache for one Observation Domain, with what feeds it and where it
/// exports to: its own counters, selection states and Exporting Processes.
struct Metering {
    /// The line before what is shown of it, when there are several.
    title: String,
    param: FlowTrackParameters,
    run: LayoutRun,
    targets: NetflowTarget,
    /// The Selection Sequences whose output enters the Cache: for each Observation Point,
    /// its own instances of the Selection Processes.  Without a configuration file there is
    /// one Observation Point with none.
    selection: Vec<PointSelection>,
    want_v6: bool,
    expiry_wakeup: Option<Instant>,
}

struct PointSelection {
    /// The index of the Observation Point.
    point: usize,
    processes: Vec<SelectionProcess>,
}

/// Gives every Cache of Packet Reports its Report Interpretation (RFC 5476 section 6.5).
fn set_reports(
    caches: &mut [Metering],
    units: &[(usize, u32)],
    layouts: &[Option<Layout>],
    cache_args: &[&RsoftflowdArgs],
) {
    for (cache, &(index, _)) in caches.iter_mut().zip(units) {
        let layout = layouts.get(index).and_then(Option::as_ref);
        let of_cache = cache_args[index];
        let options: Vec<ReportOptions> = std::iter::once(of_cache)
            .chain(&of_cache.more_exporters)
            .map(|exporter| exporter.report_options)
            .collect();
        // Only the records with a selectionSequenceId are Packet Reports.
        if !layout.is_some_and(|l| l.immediate && l.fields.iter().any(|f| f.ie.id == 301)) {
            if options.iter().any(|o| o.configured) {
                log::warn!(
                    "The options of the Exporting Process are not used: its Cache is not an immediateCache with selectionSequenceId"
                );
            }
            continue;
        }
        let sequences: Vec<Sequence> = cache
            .selection
            .iter()
            .flat_map(|selection| {
                selection.processes.iter().map(|process| Sequence {
                    id: process.sequence_id,
                    // Numbered from 1 in the order of the configuration.
                    observation_point: selection.point as u64 + 1,
                    selectors: process.reports().collect(),
                })
            })
            .collect();
        let elements: Vec<u16> = layout
            .iter()
            .flat_map(|l| &l.fields)
            .map(|field| field.ie.id)
            .collect();
        match options
            .into_iter()
            .map(|options| {
                let mut report = Report::new(&sequences, options)?;
                report.add_accuracy(&elements)?;
                Ok::<_, String>(report)
            })
            .collect::<Result<Vec<_>, _>>()
        {
            Ok(reports) => cache.run.set_reports(reports),
            Err(e) => {
                eprintln!("rsoftflowd: cannot use the configuration file: {e}");
                std::process::exit(1);
            }
        }
    }
}

/// Sends the periodic PSAMP Reports of a Cache that are due, and with `force` the statistics.
fn send_reports(cache: &mut Metering, force: bool) {
    let Metering {
        run,
        param,
        targets,
        selection,
        ..
    } = cache;
    let counters = || {
        selection
            .iter()
            .flat_map(|selection| &selection.processes)
            .map(|process| {
                let (observed, selected) = process.counters();
                SequenceCounters {
                    id: process.sequence_id,
                    observed,
                    selected,
                }
            })
            .collect()
    };
    run.send_reports(&counters, force, targets, param);
}

/// Gives a packet of the Observation Point `point` to every Cache that it feeds, once for
/// each of the Selection Processes that selects it.
fn feed_packet(
    caches: &mut [Metering],
    scratch: &mut ParsedPacket,
    raw: &RawPacket<'_>,
    input: (usize, u32),
) {
    let (point, interface) = input;
    for cache in caches {
        let Metering {
            selection,
            param,
            run,
            targets,
            want_v6,
            ..
        } = cache;
        let Some(sequences) = selection.iter_mut().find(|s| s.point == point) else {
            continue;
        };
        param.input_interface = Some(interface);
        count_selections(param, &mut sequences.processes, raw, |param| {
            layout_cb(param, run, scratch, raw, *want_v6, targets);
        });
    }
}

/// The line before what is shown of one Cache, when there are several.
fn cache_title(caches: &[Metering], cache: &Metering) -> String {
    if caches.len() > 1 {
        cache.title.clone()
    } else {
        String::new()
    }
}

/// The sums of the libpcap counters of the inputs; `None` while none has been read.
fn total_pcap_stats(stats: &[SharedPcapStats]) -> Option<(u64, u64, u64)> {
    stats
        .iter()
        .filter_map(|input| *input.lock().unwrap())
        .reduce(|a, b| (a.0 + b.0, a.1 + b.1, a.2 + b.2))
}

/// The statistics of all Caches, without the header.
fn statistics_of(caches: &[Metering], pcap_stats: Option<(u64, u64, u64)>) -> String {
    caches
        .iter()
        .map(|c| {
            cache_title(caches, c)
                + &render_layout_statistics_body(&c.param, pcap_stats, c.run.summary())
        })
        .collect()
}

/// The interface index and the name of one of several inputs, as `init_tracker()` gives them
/// for one.
fn input_interface(input: &InputOptions) -> (u16, String) {
    let Some(spec) = input.interface.as_deref() else {
        return (0, input.pcap_file.clone().unwrap_or_default());
    };
    let (given, name) = parse_interface_spec(spec);
    let index = if spec.contains(':') {
        given
    } else {
        nix::net::if_::if_nametoindex(name.as_str()).unwrap_or(1) as u16
    };
    (index, name)
}

/// The encoder of an Exporting Process after the first one of its Cache.
fn more_encoder(
    args: &RsoftflowdArgs,
    layout: &Layout,
    split: bool,
    if_index: u16,
) -> Result<LayoutRunEncoder, String> {
    if args.netflow_version == "ntopng" {
        return Ok(LayoutRunEncoder::Ntopng(Some(layout.clone())));
    }
    let mut encoder = LayoutRun::encoder(layout, export_version(args) as u16, split)?;
    match &mut encoder {
        LayoutRunEncoder::Template(encoder) => {
            encoder.if_index = u32::from(if_index);
            encoder.max_payload = Some(max_l4_payload(args));
        }
        LayoutRunEncoder::Fixed(encoder) => {
            encoder.if_index = u32::from(if_index);
            encoder.max_packet_size = args.max_packet_size;
            encoder.max_l4_payload = args.max_l4_payload_size.map(|size| size as usize);
        }
        LayoutRunEncoder::Ntopng(_) => {}
    }
    Ok(encoder)
}

fn max_l4_payload(args: &RsoftflowdArgs) -> usize {
    args.max_l4_payload_size
        .map_or(IPFIX_SOFTFLOWD_MAX_L4_PAYLOAD_SIZE, |size| size as usize)
}

/// The flow table and the encoder of the first Exporting Process of a Cache.
fn new_layout_run(
    args: &RsoftflowdArgs,
    layout: Option<&Layout>,
    split: bool,
    track_level: TrackLevel,
    if_index: u16,
) -> LayoutRun {
    let is_ntopng = args.netflow_version.to_lowercase() == "ntopng";
    let version = export_version(args);
    let mut run = match layout {
        Some(layout) => {
            let run = if is_ntopng {
                Ok(LayoutRun::new_ntopng(layout))
            } else {
                LayoutRun::new(layout, version as u16, split)
            };
            match run {
                Ok(mut run) => {
                    run.set_if_index(if_index);
                    run
                }
                Err(e) => {
                    eprintln!("rsoftflowd: cannot use the configuration file: {e}");
                    std::process::exit(1);
                }
            }
        }
        None => {
            let time_format = match args.time_format.as_deref() {
                Some("sec") => b's',
                Some("milli") => b'm',
                Some("micro") => b'M',
                Some("nano") => b'n',
                _ => 0,
            };
            let opts = rsoftflowd::cache::layout::preset::PresetOptions {
                track_level,
                bi_flag: args.bidirection,
                time_format,
                max_num_label: args.max_num_label.unwrap_or(0) as u8,
                // PSAMP exports the packets themselves: its table stays empty.
                version: if args.netflow_version.to_lowercase() == "psamp" {
                    10
                } else {
                    version as u16
                },
                if_index: u32::from(if_index),
            };
            let run = if is_ntopng {
                LayoutRun::ntopng(&opts)
            } else {
                LayoutRun::preset(&opts)
            };
            match run {
                Ok(run) => run,
                Err(e) => {
                    eprintln!("rsoftflowd: cannot initialize preset layout: {e}");
                    std::process::exit(1);
                }
            }
        }
    };
    run.set_packet_limits(
        args.max_packet_size,
        args.max_l4_payload_size.map(|size| size as usize),
    );
    if args.discard {
        run.set_discard();
    }
    run
}

/// Makes the sockets of the Exporting Processes of a Cache.  `encoders` are those of
/// `args.more_exporters`.
fn connect(
    cache: &mut Metering,
    args: &RsoftflowdArgs,
    layout: Option<&Layout>,
    encoders: Vec<LayoutRunEncoder>,
) {
    if !args.discard {
        let is_ntopng = args.netflow_version.to_lowercase() == "ntopng";
        setup_export_targets(
            args,
            &mut cache.targets,
            is_ntopng,
            &cache.param.exporter_addrs,
        );
    }
    let Some(layout) = layout else {
        return;
    };
    for (more, encoder) in args.more_exporters.iter().zip(encoders) {
        let exporter_addrs = resolve_exporter_addrs(more);
        let mut targets = NetflowTarget {
            destinations: Vec::new(),
            version: export_version(more),
            is_loadbalance: more.load_balance,
        };
        let is_ntopng = more.netflow_version == "ntopng";
        setup_export_targets(more, &mut targets, is_ntopng, &exporter_addrs);
        cache.run.add_exporting_process(
            layout,
            &cache.param.exporter_addrs,
            ExportingProcess {
                encoder,
                targets,
                clock: LayoutClock::with_settings(template_settings(more)),
                state: ExportState::new(exporter_addrs),
            },
        );
    }
}

fn resolve_ctl_path(args: &RsoftflowdArgs) -> Option<String> {
    let ctl_path = args
        .ctlsock
        .as_deref()
        .map(|p| {
            if p == "none" {
                "".to_string()
            } else {
                p.to_string()
            }
        })
        .or_else(|| {
            if args.pcap_file.is_some() {
                None
            } else {
                Some("/var/run/softflowd.ctl".to_string())
            }
        });
    if ctl_path.as_deref() == Some("") {
        None
    } else {
        ctl_path
    }
}

fn daemonize_and_init_log(args: &RsoftflowdArgs) {
    if !args.dont_fork && !args.debug && args.pcap_file.is_none() {
        let res = nix::unistd::daemon(true, false);
        if let Err(e) = res {
            eprintln!("Failed to daemonise: {}", e);
            std::process::exit(1);
        }
    }

    let log_level = if args.debug {
        log::LevelFilter::Debug
    } else {
        log::LevelFilter::Info
    };
    // As C: -d, -D and -r (a file) run in the foreground and log to standard error.
    if args.dont_fork || args.debug || args.pcap_file.is_some() {
        struct StderrLogger;
        impl log::Log for StderrLogger {
            fn enabled(&self, metadata: &log::Metadata) -> bool {
                metadata.level() <= log::max_level()
            }
            fn log(&self, record: &log::Record) {
                if self.enabled(record.metadata()) {
                    eprintln!("{}", record.args());
                }
            }
            fn flush(&self) {
                let _ = std::io::stderr().flush();
            }
        }
        static STDERR_LOGGER: StderrLogger = StderrLogger;
        let _ = log::set_logger(&STDERR_LOGGER);
        log::set_max_level(log_level);
    } else {
        match syslog::init(syslog::Facility::LOG_DAEMON, log_level, Some("rsoftflowd")) {
            Ok(()) => {}
            Err(e) => {
                eprintln!("Failed to initialize syslog: {}", e);
            }
        }
    }
}

fn resolve_and_write_pidfile(args: &RsoftflowdArgs) -> Option<String> {
    let pidfile_path = match args.pidfile.as_deref() {
        Some("none") => None,
        Some(path) => Some(path.to_string()),
        None => {
            if args.dont_fork || args.debug || args.pcap_file.is_some() {
                None
            } else {
                Some("/var/run/softflowd.pid".to_string())
            }
        }
    };

    if let Some(ref path) = pidfile_path {
        if let Ok(content) = std::fs::read_to_string(path)
            && let Ok(pid) = content.trim().parse::<i32>()
            && pid > 0
        {
            let res = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None);
            if res.is_ok() || res.err() == Some(nix::errno::Errno::EPERM) {
                eprintln!("Already running under pid {}", pid);
                std::process::exit(1);
            }
        }
        if let Err(e) = std::fs::write(path, format!("{}\n", std::process::id())) {
            if !args.dont_fork && !args.debug && args.pcap_file.is_some() {
                eprintln!("Couldn't open pidfile {}: {}", path, e);
                std::process::exit(1);
            } else {
                log::warn!("Could not write PID file {}: {}", path, e);
            }
        }
    }

    pidfile_path
}

#[allow(clippy::too_many_arguments)]
fn run_main_loop(
    mut caches: Vec<Metering>,
    ctl_path: Option<String>,
    control_listener: Option<UnixListener>,
    pcap_file_mode: bool,
    pcap_stats: Vec<SharedPcapStats>,
    packet_rx: std::sync::mpsc::Receiver<PacketEvent>,
    pidfile_path: Option<String>,
    boottime: libc::clock_t,
    cmd_rx: std::sync::mpsc::Receiver<ControlCommand>,
    mut file_source: Option<FileSource>,
    mut merged_files: Option<MergedFiles>,
    // The Observation Point and the interface index of each input.
    inputs: Vec<(usize, u32)>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut stop_gather = false;
    // The parsed packet that every packet is written into, as C passes one flow structure.
    let mut scratch = ParsedPacket::default();
    // As C: 1 after an error that ended the run, otherwise 0.
    let mut exit_status = 0;
    let pid = std::process::id();
    let prefix = format!("softflowd[{}]: ", pid);

    loop {
        // Handle control commands
        while let Ok(cmd) = cmd_rx.try_recv() {
            match cmd {
                ControlCommand::Statistics { resp } => {
                    let st = total_pcap_stats(&pcap_stats);
                    rsoftflowd::exporter::export_worker::merge_counters(&mut caches[0].param);
                    let stats_str = with_header(&caches[0].param, statistics_of(&caches, st));
                    let _ = resp.send(format!("{}{}", prefix, stats_str));
                }
                ControlCommand::DumpFlows { resp } => {
                    let dump_str: String = caches
                        .iter()
                        .map(|c| cache_title(&caches, c) + &c.run.dump())
                        .collect();
                    let _ = resp.send(format!("{}Dumping flow data:\n{}", prefix, dump_str));
                }
                ControlCommand::Shutdown { resp } => {
                    // As C: the loop is left with the return value of the control socket,
                    // so the status is 1 (a signal gives 0).
                    exit_status = 1;
                    GRACEFUL_SHUTDOWN.store(true, std::sync::atomic::Ordering::SeqCst);
                    let _ = resp.send(format!("{}Shutting down gracefully...\n", prefix));
                }
                ControlCommand::ExpireAll { resp } => {
                    let count: usize = caches
                        .iter_mut()
                        .map(|c| c.run.expire(ExpireMode::All, &c.targets, &mut c.param))
                        .sum();
                    let _ = resp.send(format!("{}Expired {} flows.\n", prefix, count));
                }
                ControlCommand::DeleteAll { resp } => {
                    let mut count = 0;
                    for cache in &mut caches {
                        count += cache.run.summary().active_flows;
                        cache.run.table.clear();
                    }
                    let _ = resp.send(format!("{}Deleted {} flows.\n", prefix, count));
                }
                ControlCommand::Exit { resp } => {
                    log::warn!("Exiting immediately on user request");
                    let _ = resp.send(format!("{}Exiting now...\n", prefix));
                    if let Some(ref path) = ctl_path {
                        let _ = std::fs::remove_file(path);
                    }
                    if let Some(ref path) = pidfile_path {
                        let _ = std::fs::remove_file(path);
                    }
                    std::process::exit(1); // as C, see Shutdown
                }
                ControlCommand::DebugPlus { resp } => {
                    log::set_max_level(log::LevelFilter::Debug);
                    let _ = resp.send(format!("{}Debug level increased.\n", prefix));
                }
                ControlCommand::DebugMinus { resp } => {
                    log::set_max_level(log::LevelFilter::Info);
                    let _ = resp.send(format!("{}Debug level decreased.\n", prefix));
                }
                ControlCommand::StartGather { resp } => {
                    stop_gather = false;
                    let _ = resp.send(format!("{}Data collection resumed.\n", prefix));
                }
                ControlCommand::StopGather { resp } => {
                    stop_gather = true;
                    let _ = resp.send(format!("{}Data collection stopped.\n", prefix));
                }
                ControlCommand::SendTemplate { resp } => {
                    rsoftflowd::exporter::export_common::ipfix_resend_template();
                    let _ = resp.send(format!(
                        "{}Template will be sent at next flow export\n",
                        prefix
                    ));
                }
                ControlCommand::Timeouts { resp } => {
                    let timeouts_str: String = caches
                        .iter()
                        .map(|c| cache_title(&caches, c) + &render_timeouts(&c.param))
                        .collect();
                    let _ = resp.send(format!("{}Printing timeouts:\n{}", prefix, timeouts_str));
                }
                ControlCommand::Help { resp } => {
                    let _ = resp.send(render_help().to_string());
                }
            }
        }

        // A shutdown request is handled at the end of the loop, where the flows
        // are exported before the program exits.
        if HUP_RECEIVED.swap(false, Ordering::SeqCst) {
            log::info!("SIGHUP received (config reload not implemented)");
        }
        if USR1_RECEIVED.swap(false, Ordering::SeqCst) {
            log::info!(
                "stats: tracked={} total_packets={}",
                caches
                    .iter()
                    .map(|c| c.run.summary().active_flows)
                    .sum::<usize>(),
                // Every Cache is given every packet.
                caches[0].param.total_packets
            );
        }

        // Process incoming packet events
        let mut packets_processed_this_loop = 0;
        let mut channel_disconnected = false;
        let mut read_error: Option<String> = None;
        // As pcap_dispatch(max_flows) of C: a batch is at most `-m` packets.  With
        // -r the batch is complete unless the file ends, so that it does not
        // depend on the speed of the capture thread.
        let batch_limit = caches
            .iter()
            .map(|c| c.param.max_flows as usize)
            .min()
            .unwrap_or(1);
        loop {
            // A regular pcap file is read here, packet by packet, without the capture thread.
            if let Some(source) = file_source.as_mut() {
                match source.capture.next_packet() {
                    Ok(packet) => {
                        if !stop_gather {
                            #[allow(clippy::unnecessary_cast)]
                            let timestamp = TimeVal {
                                tv_sec: packet.header.ts.tv_sec as i64,
                                tv_usec: packet.header.ts.tv_usec as i32,
                            };
                            let raw = RawPacket {
                                linktype: source.linktype,
                                data: packet.data,
                                caplen: packet.header.caplen,
                                orig_len: packet.header.len,
                                timestamp,
                            };
                            feed_packet(&mut caches, &mut scratch, &raw, inputs[0]);
                        }
                        packets_processed_this_loop += 1;
                        if packets_processed_this_loop >= batch_limit {
                            break;
                        }
                    }
                    Err(pcap::Error::NoMorePackets) => {
                        // The statistics of a file are read once, at its end.
                        if let Ok(st) = source.capture.stats() {
                            *pcap_stats[0].lock().unwrap() =
                                Some((st.received as u64, st.dropped as u64, st.if_dropped as u64));
                        }
                        log::info!("Shutting down after pcap EOF");
                        channel_disconnected = true;
                        break;
                    }
                    Err(e) => {
                        read_error = Some(e.to_string());
                        break;
                    }
                }
                continue;
            }
            // Several files are read here too, merged by the time of their packets.
            let next = if let Some(files) = merged_files.as_mut() {
                match files.next_packet() {
                    Ok(Some(event)) => Ok(PacketEvent::Raw(event)),
                    Ok(None) => {
                        log::info!("Shutting down after pcap EOF");
                        Err(std::sync::mpsc::TryRecvError::Disconnected)
                    }
                    Err(message) => Ok(PacketEvent::ReadError(message)),
                }
            } else if pcap_file_mode {
                packet_rx
                    .recv_timeout(Duration::from_millis(50))
                    .map_err(|e| match e {
                        std::sync::mpsc::RecvTimeoutError::Timeout => {
                            std::sync::mpsc::TryRecvError::Empty
                        }
                        std::sync::mpsc::RecvTimeoutError::Disconnected => {
                            std::sync::mpsc::TryRecvError::Disconnected
                        }
                    })
            } else {
                packet_rx.try_recv()
            };
            match next {
                Ok(PacketEvent::ReadError(message)) => {
                    read_error = Some(message);
                    break;
                }
                Ok(PacketEvent::Raw(raw_event)) => {
                    if !stop_gather {
                        let raw = RawPacket {
                            linktype: raw_event.linktype,
                            data: &raw_event.data,
                            caplen: raw_event.caplen,
                            orig_len: raw_event.orig_len,
                            timestamp: raw_event.timestamp,
                        };
                        let input = inputs[raw_event.source];
                        feed_packet(&mut caches, &mut scratch, &raw, input);
                    }
                    packets_processed_this_loop += 1;
                    if packets_processed_this_loop >= batch_limit {
                        break;
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    break;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    channel_disconnected = true;
                    break;
                }
            }
        }

        for cache in &mut caches {
            let Metering {
                run,
                param,
                targets,
                expiry_wakeup,
                ..
            } = cache;
            // Over -m after the batch, or a flow is due: scan, and force-expire the
            // oldest flows over -m, exporting them together, as C does.
            // As C: the expiry is looked at when poll() returns, that is, when a packet
            // came or the timeout that next_expire() gave has passed.
            let timed_out = expiry_wakeup.is_some_and(|w| Instant::now() >= w);
            // After a read error C leaves the loop at once: no expiry follows.
            let (flows_held, flow_is_due) = (run.table.flows.len(), run.due(param));
            if read_error.is_none()
                && (flows_held > param.max_flows as usize
                    || ((packets_processed_this_loop > 0 || timed_out) && flow_is_due))
            {
                let mode = if pcap_file_mode {
                    ExpireMode::Forced
                } else {
                    ExpireMode::Normal
                };
                run.expire_over_limit(mode, targets, param);
            }

            // The next timeout of poll(), computed again after every round (C).
            if packets_processed_this_loop > 0 || timed_out || expiry_wakeup.is_none() {
                let wait = run.next_expire(param);
                *expiry_wakeup = wait.map(|ms| Instant::now() + Duration::from_millis(ms));
            }

            // The templates are sent again while there is no data.  With -M the export
            // thread does it.
            if param.is_psamp {
                send_psamp_idle_template(targets, param);
            } else {
                run.send_idle_template(targets, param);
            }
            send_reports(cache, false);
        }

        // Small sleep to yield CPU in live mode, unless we processed packets
        if packets_processed_this_loop == 0 {
            thread::sleep(Duration::from_millis(1));
        }

        // In offline PCAP file mode, if the packet channel is empty and thread has finished, we exit!
        if read_error.is_some()
            || (pcap_file_mode && channel_disconnected)
            || GRACEFUL_SHUTDOWN.load(std::sync::atomic::Ordering::SeqCst)
        {
            if let Some(ref message) = read_error {
                // As C: the flows that are still in the table are not exported.
                log::error!("Exiting on pcap_dispatch: {}", message);
                log::error!("Exiting immediately on internal error");
                exit_status = 1;
            } else {
                log::warn!("Shutting down on user request");
                for c in &mut caches {
                    c.run.expire(ExpireMode::All, &c.targets, &mut c.param);
                    send_reports(c, true);
                }
            }
            // -M: everything that was handed over is sent before the counters are read.
            rsoftflowd::exporter::export_worker::finish(&mut caches[0].param);
            // As C: the statistics go to stdout only when a file is read (-r),
            // not at the end of a live capture.
            if pcap_file_mode {
                let st = total_pcap_stats(&pcap_stats);
                print!("{}", statistics_of(&caches, st));
            }
            break;
        }
    }

    // Close control socket listener first, then remove file
    drop(control_listener);

    // Cleanup UNIX socket file and PID file
    if let Some(ref path) = ctl_path {
        let _ = std::fs::remove_file(path);
    }
    if let Some(ref path) = pidfile_path {
        let _ = std::fs::remove_file(path);
    }

    if caches[0].param.gauge_clock {
        let total_clocks = cpu_clock() - boottime;
        eprintln!("cpu clocks: {}", total_clocks);
        if caches[0].param.use_thread {
            eprintln!("cpu clocks (export): n/a with threaded export");
        } else {
            eprintln!(
                "cpu clocks (export): {} ({} calls)",
                caches
                    .iter()
                    .map(|c| c.param.export_clocks)
                    .sum::<libc::clock_t>(),
                caches.iter().map(|c| c.param.export_calls).sum::<u64>()
            );
        }
    }

    // The messages that wait for rateLimit are sent before the program ends.
    drop(caches);

    if exit_status != 0 {
        use std::io::Write;
        let _ = std::io::stdout().flush();
        std::process::exit(exit_status);
    }

    Ok(())
}

/// Main entry point of rsoftflowd.
///
/// Original: softflowd.c (`main()`)
pub fn main() -> Result<(), Box<dyn std::error::Error>> {
    // "rsoftflowd --collector [options]": run as the collector.  It has its own options, so
    // this is only accepted as the first argument.  Nothing of the exporter is set up.
    let mut argv = std::env::args_os().skip(1);
    if argv.next().is_some_and(|first| first == "--collector") {
        rsoftflowd::collector_cli::run(
            std::iter::once("rsoftflowd --collector".into()).chain(argv),
        );
        return Ok(());
    }

    let mut args: RsoftflowdArgs = parse_daemon_args_or_exit();
    let config = load_config_or_exit(&mut args);

    let rsock = validate_options(&args);
    let (track_level, boottime, if_index, mut param) = init_tracker(&args);

    param.report_lack_of_resources = config.is_some();

    ipfix_set_template_refresh(
        args.template_refresh_packets,
        args.template_refresh_timeout
            .or(Some(IPFIX_DEFAULT_TEMPLATE_TIMEOUT)),
    );
    // Copies of the templates only help where they can be lost: over UDP.
    if args.transport_protocol.eq_ignore_ascii_case("udp") {
        ipfix_set_template_initial_count(args.template_initial_count);
        // RFC 7011 section 8.4: also without data, unless a file is read.
        ipfix_set_idle_templates(args.pcap_file.is_none());
    }

    let is_psamp = args.netflow_version.to_lowercase() == "psamp";
    param.is_psamp = is_psamp;
    let version = export_version(&args);
    let path = config
        .as_ref()
        .and_then(|cfg| rsoftflowd::config::pipeline::resolve(cfg).ok());
    let layouts = config
        .as_ref()
        .map(rsoftflowd::config::apply::path_layouts)
        .unwrap_or_default();
    let splits = config
        .as_ref()
        .map(rsoftflowd::config::apply::path_splits)
        .unwrap_or_default();

    // The inputs: those of `args.inputs`, or the one of `-i`, `-r` or `-R`.
    let inputs = if args.inputs.is_empty() {
        vec![InputOptions {
            point: 0,
            interface: args.interface.clone(),
            pcap_file: args.pcap_file.clone(),
            no_promisc: args.no_promisc,
            capture_length: args.capture_length,
        }]
    } else {
        args.inputs.clone()
    };
    // The interface index and the name of each input.
    let interfaces: Vec<(u16, String)> = if inputs.len() == 1 {
        vec![(if_index, param.interface_name.clone())]
    } else {
        inputs.iter().map(input_interface).collect()
    };

    // One entry for each Cache and Observation Domain; without a configuration file there
    // is one.
    let cache_args: Vec<&RsoftflowdArgs> =
        std::iter::once(&args).chain(&args.more_caches).collect();
    let units = path.as_ref().map_or_else(|| vec![(0, 0)], |p| p.units());
    if units.len() > 1 && (param.use_thread || is_psamp) {
        eprintln!("rsoftflowd: -M and PSAMP cannot be used with several Observation Domains");
        std::process::exit(1);
    }
    let several_domains = units.iter().any(|unit| unit.1 != units[0].1);
    let mut first_param = Some(param);
    let mut caches = Vec::new();
    let mut encoders = Vec::new();
    for (unit, &(index, domain)) in units.iter().enumerate() {
        let of_cache = cache_args[index];
        let mut param = match first_param.take() {
            Some(param) => param,
            None => {
                validate_exporter_options(of_cache);
                let (_, _, _, mut param) = init_tracker(of_cache);
                param.report_lack_of_resources = true;
                param
            }
        };
        param.observation_domain_id = domain;

        // The Observation Points of the domain that feed the Cache.
        let points: Vec<usize> = path.as_ref().map_or_else(
            || vec![0],
            |p| {
                p.points
                    .iter()
                    .enumerate()
                    .filter(|(_, point)| {
                        point.observation_domain_id == domain
                            && point
                                .selection_processes
                                .iter()
                                .any(|name| p.caches[index].selection_processes.contains(name))
                    })
                    .map(|(at, _)| at)
                    .collect()
            },
        );
        // The flows do not record their interface: it is known with one input only.
        let mut of_unit = inputs
            .iter()
            .zip(&interfaces)
            .filter(|(input, _)| points.contains(&input.point))
            .map(|(_, interface)| interface);
        let (if_index, interface_name) = match (of_unit.next(), of_unit.next()) {
            (Some(only), None) => only.clone(),
            _ => (0, String::new()),
        };
        param.interface_name = interface_name;

        let mut title = String::new();
        if let Some(cache) = path.as_ref().map(|p| &p.caches[index]) {
            let domain = if several_domains {
                format!(" (Observation Domain {domain})")
            } else {
                String::new()
            };
            title = format!("Cache \"{}\"{domain}:\n", cache.name);
        }

        let layout = layouts.get(index).and_then(Option::as_ref);
        let split = |exporter: usize| {
            splits
                .get(index)
                .and_then(|s: &Vec<bool>| s.get(exporter))
                .copied()
                .unwrap_or(true)
        };
        let mut run = new_layout_run(of_cache, layout, split(0), track_level, if_index);
        // -F, or flowLookup of the configuration file, which the tracker has taken.
        run.set_flow_lookup(param.flow_lookup);
        // The settings of the whole program are those of the first unit.
        if unit > 0 {
            run.set_first_settings(template_settings(of_cache), max_l4_payload(of_cache));
        }
        // `check_layout()` has seen that there is a cacheLayout when there are several.
        let mut more = Vec::new();
        for (exporter, exporter_args) in of_cache.more_exporters.iter().enumerate() {
            validate_exporter_options(exporter_args);
            let Some(layout) = layout else {
                break;
            };
            match more_encoder(exporter_args, layout, split(exporter + 1), if_index) {
                Ok(encoder) => more.push(encoder),
                Err(e) => {
                    eprintln!("rsoftflowd: cannot use the configuration file: {e}");
                    std::process::exit(1);
                }
            }
        }
        encoders.push(more);
        let want_v6 = of_cache.always_v6
            || std::iter::once(of_cache)
                .chain(&of_cache.more_exporters)
                .any(|a| matches!(export_version(a), 9 | 10));
        caches.push(Metering {
            title,
            targets: NetflowTarget {
                destinations: Vec::new(),
                version: export_version(of_cache),
                is_loadbalance: of_cache.load_balance,
            },
            param,
            run,
            selection: points
                .iter()
                .map(|&point| PointSelection {
                    point,
                    processes: Vec::new(),
                })
                .collect(),
            want_v6,
            expiry_wakeup: None,
        });
    }

    let (cmd_tx, cmd_rx) = channel::<ControlCommand>();
    let ctl_path = resolve_ctl_path(&args);
    let mut control_listener = None;
    if let Some(ref path) = ctl_path {
        match bind_control_socket(path) {
            Ok(listener) => control_listener = Some(listener),
            Err(e) => {
                // C: unix_listener(): the text of errno, without "(os error N)".
                let text = e.to_string();
                let text = text.split(" (os error").next().unwrap_or(&text);
                if text.contains("shorter than SUN_LEN") {
                    eprintln!("control socket path too long");
                } else {
                    eprintln!("unix domain bind(\"{path}\") error: {text}");
                }
                std::process::exit(1);
            }
        }
    }

    let (packet_tx, packet_rx) = channel::<PacketEvent>();

    // The sources are opened before the daemonization and before the privileges
    // are dropped, as the C version does.  The threads that read them are started
    // after the daemonization and the start-up log lines below (a thread does not
    // survive a fork).
    // As C: -R is the source only when neither -i nor -r is given.  Otherwise its socket
    // stays bound (in `rsock`) and is not read.
    let mut pcap_file_mode = false;
    let mut pcap_stats: Vec<SharedPcapStats> = Vec::new();
    let mut file_sources: Vec<(usize, FileSource, SharedPcapStats)> = Vec::new();
    let mut start_captures: Vec<CaptureStart> = Vec::new();
    let mut linktypes = Vec::new();
    let mut capture_devs = Vec::new();
    // The octets that the packet sections of the Layouts need from a frame.  The link layer,
    // VLAN, MPLS and IP headers are before a section of the IP payload.
    let sections = layouts
        .iter()
        .flatten()
        .flat_map(|l| &l.fields)
        .map(|f| match f.ie.id {
            315 => u32::from(f.max_octets),
            313 | 314 | 316 | 317 => u32::from(f.max_octets) + 128,
            _ => 0,
        })
        .max()
        .unwrap_or(0);
    for (source, input) in inputs.iter().enumerate() {
        let mut of_input = args.clone();
        of_input.interface = input.interface.clone();
        of_input.pcap_file = input.pcap_file.clone();
        of_input.no_promisc = input.no_promisc;
        of_input.capture_length = input.capture_length;
        if sections > 0 && input.pcap_file.is_none() {
            match input.capture_length {
                // 256 is the capture length without -C.
                None => of_input.capture_length = Some(sections.max(256)),
                Some(length) if length < sections => eprintln!(
                    "rsoftflowd: warning: the capture length {length} cuts the packet sections"
                ),
                Some(_) => {}
            }
        }
        let capture_dev = input.interface.as_deref().map(|if_spec| {
            let (_, name) = parse_interface_spec(if_spec);
            if name.is_empty() {
                eprintln!("Wrong interface is specified.\n");
                std::process::exit(1);
            }
            name
        });
        let stats: SharedPcapStats = Arc::new(Mutex::new(None));
        pcap_stats.push(stats.clone());
        if let Some(socket) = rsock
            .as_ref()
            .filter(|_| input.interface.is_none() && input.pcap_file.is_none())
        {
            let socket = socket
                .try_clone()
                .expect("Failed to duplicate the PSAMP receive socket");
            let packet_tx = packet_tx.clone();
            start_captures.push(Box::new(move || {
                spawn_psamp_receiver(socket, packet_tx, &GRACEFUL_SHUTDOWN)
            }));
            linktypes.push(rsoftflowd::packet_parser::DLT_EN10MB);
        } else {
            let (file_mode, file_source, start, linktype) = setup_packet_capture(
                &of_input,
                capture_dev.as_deref(),
                track_level,
                caches[0].param.max_num_label,
                args.full_transport_header_check,
                source,
                packet_tx.clone(),
                stats.clone(),
                &GRACEFUL_SHUTDOWN,
            );
            pcap_file_mode |= file_mode;
            // Merged by time, which needs files that are read here.
            if inputs.len() > 1 && file_mode && file_source.is_none() {
                eprintln!("rsoftflowd: several offlineFile have to be regular files");
                std::process::exit(1);
            }
            if let Some(file) = file_source {
                file_sources.push((source, file, stats));
            }
            start_captures.push(start);
            linktypes.push(linktype);
        }
        capture_devs.push(capture_dev);
    }
    // The channel ends when the threads that read do.
    drop(packet_tx);
    let (file_source, merged_files) = if inputs.len() > 1 && !file_sources.is_empty() {
        (None, Some(MergedFiles::new(file_sources)))
    } else {
        (file_sources.pop().map(|(_, file, _)| file), None)
    };

    if let (Some(cfg), Some(path)) = (config.as_ref(), path.as_ref()) {
        for (at, point) in path.points.iter().enumerate() {
            // Each Observation Point has its own instances of the Selectors (RFC 6728
            // section 3.1).
            let mut processes = match rsoftflowd::selector::build(cfg) {
                Ok(processes) => processes,
                Err(errors) => {
                    for e in errors {
                        eprintln!("{e}");
                    }
                    std::process::exit(1);
                }
            };
            // Only the Selection Processes of the Observation Point see its packets.
            processes.retain(|p| point.selection_processes.iter().any(|n| n == p.name()));
            for process in &mut processes {
                let mut datalinks = inputs
                    .iter()
                    .zip(&linktypes)
                    .filter(|(input, _)| input.point == at)
                    .map(|(_, linktype)| *linktype);
                let Some(linktype) = datalinks.next() else {
                    continue;
                };
                if datalinks.any(|other| other != linktype) {
                    eprintln!(
                        "rsoftflowd: the interfaces of the observationPoint \"{}\" have different data link types",
                        point.name
                    );
                    std::process::exit(1);
                }
                if let Err(e) = process.set_datalink(linktype) {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            }
            for mut process in processes {
                let name = process.name().to_string();
                // Selection Sequences are numbered in the order of the configuration.
                let earlier: usize = path.points[..at]
                    .iter()
                    .map(|p| p.selection_processes.len())
                    .sum();
                let among = point.selection_processes.iter().position(|n| *n == name);
                process.sequence_id = (earlier + among.unwrap_or(0) + 1) as u64;
                let Some(index) = path
                    .caches
                    .iter()
                    .position(|c| c.selection_processes.contains(&name))
                else {
                    continue;
                };
                let unit = units
                    .iter()
                    .position(|&unit| unit == (index, point.observation_domain_id));
                if let Some(sequences) =
                    unit.and_then(|u| caches[u].selection.iter_mut().find(|s| s.point == at))
                {
                    sequences.processes.push(process);
                }
            }
        }
    }

    // dataLinkFrameSection starts at an Ethernet header.
    let frame_sections = layouts
        .iter()
        .flatten()
        .any(|l| l.fields.iter().any(|f| f.ie.id == 315));
    if frame_sections
        && linktypes
            .iter()
            .any(|&t| t != rsoftflowd::packet_parser::DLT_EN10MB)
    {
        eprintln!("rsoftflowd: dataLinkFrameSection needs Ethernet inputs");
        std::process::exit(1);
    }

    // As C: with ethernet-level tracking and no -H, the direction MAC is that of the capture
    // interface.
    if track_level >= TrackLevel::FullVlanEther
        && !caches[0].param.direction_mac_set
        && let [Some(dev)] = capture_devs.as_slice()
    {
        if let Some(mac) = interface_mac(dev) {
            for cache in &mut caches {
                cache.param.direction_mac = Some(mac);
                cache.param.direction_mac_set = true;
            }
            if args.debug {
                eprintln!(
                    "Auto-detected direction MAC {} from interface {}",
                    format_ethermac(&mac),
                    dev
                );
            }
        } else if args.debug {
            eprintln!(
                "Could not auto-detect MAC address of {dev}; flowDirection will use canonical ordering"
            );
        }
    }

    // As C: after the flow table is sized, and before the daemon forks.
    if args.debug {
        for cache in &caches {
            flow_table_report(cache.param.flow_lookup, cache.param.max_flows);
        }
    }

    daemonize_and_init_log(&args);
    let pidfile_path = resolve_and_write_pidfile(&args);
    // The destinations are resolved and their sockets are made before the privileges are
    // dropped: the root directory of the daemon will be empty.
    let several_units = caches.len() > 1;
    for ((cache, &(index, _)), encoders) in caches.iter_mut().zip(&units).zip(encoders) {
        let of_cache = if index == 0 {
            &args
        } else {
            &args.more_caches[index - 1]
        };
        let layout = layouts.get(index).and_then(Option::as_ref);
        connect(cache, of_cache, layout, encoders);
        if several_units {
            cache
                .run
                .isolate_exporter_state(&cache.param.exporter_addrs);
        }
    }
    // As C: only a daemon drops its privileges (-d, -D and -r stay in the foreground).
    if !(args.dont_fork || args.debug || args.pcap_file.is_some()) {
        load_protocol_names();
        drop_privileges();
    }
    register_signals();

    log::info!(
        "rsoftflowd v{} starting data collection",
        env!("CARGO_PKG_VERSION")
    );
    if let (Some(path), Some(_)) = (args.config.as_deref(), config.as_ref()) {
        log::info!("Read the configuration file {path}");
    }
    // RFC 7011 section 10.3.3: over UDP, an unknown path MTU calls for messages of at most
    // 512 octets.  Warn only about a size that was asked for.
    if let Some(size) = args.max_l4_payload_size
        && size as usize > IPFIX_SOFTFLOWD_MIN_L4_PAYLOAD_SIZE
        && version == 10
        && !is_psamp
        && args.transport_protocol.eq_ignore_ascii_case("udp")
    {
        log::warn!(
            "Maximum L4 payload size {size} exceeds {IPFIX_SOFTFLOWD_MIN_L4_PAYLOAD_SIZE} octets: make sure that IPFIX messages fit in the path MTU (RFC 7011)"
        );
    }
    let cap_src = inputs
        .iter()
        .filter_map(|input| input.pcap_file.as_deref().or(input.interface.as_deref()))
        .collect::<Vec<_>>()
        .join(", ");
    let addresses = std::iter::once(&args)
        .chain(&args.more_caches)
        .flat_map(|c| std::iter::once(c).chain(&c.more_exporters))
        .flat_map(|e| e.collector.iter().flat_map(|list| list.split(',')));
    for arg in addresses {
        // The argument of -n may have no port: show the one that is used.
        let shown = rsoftflowd::cli_errors::normalize_collector_addr(arg)
            .unwrap_or_else(|| arg.to_string());
        let (host, serv) = shown.rsplit_once(':').unwrap_or((shown.as_str(), ""));
        let host = host.trim_start_matches('[').trim_end_matches(']');
        log::info!("Exporting flows from {} to [{}]:{}", cap_src, host, serv);
    }
    // As C: the boot time (SysUptime) is the time of the start of the main loop.
    let started = TimeVal::now();
    for cache in &mut caches {
        cache.param.system_boot_time = started;
    }
    set_reports(&mut caches, &units, &layouts, &cache_args);
    // The threads are started here, after the fork of the daemonization.  With -M the export
    // thread takes the sockets (PSAMP sends from the packet path, so it has none).  -M is
    // refused with a cacheLayout, so that there is one Cache.
    if let [cache] = caches.as_mut_slice()
        && cache.param.use_thread
        && !is_psamp
    {
        rsoftflowd::exporter::export_worker::start_layout(
            &mut cache.run,
            &mut cache.targets,
            &cache.param,
        );
    }
    for start in start_captures {
        start();
    }
    if let Some(ref listener) = control_listener
        && let Err(e) = spawn_control_server(listener, cmd_tx)
    {
        eprintln!("Failed to start the control socket thread: {e}");
        std::process::exit(1);
    }

    run_main_loop(
        caches,
        ctl_path,
        control_listener,
        pcap_file_mode,
        pcap_stats,
        packet_rx,
        pidfile_path,
        boottime,
        cmd_rx,
        file_source,
        merged_files,
        inputs
            .iter()
            .zip(&interfaces)
            .map(|(input, interface)| (input.point, u32::from(interface.0)))
            .collect(),
    )
}

// These tests compare with the fixed flow table.
#[cfg(all(test, feature = "softflowd_compat"))]
mod tests {
    use super::*;
    use rsoftflowd::common::FlowTracker;
    use rsoftflowd::common::{
        ExpiryReason, FLOW_END_REASON_ACTIVE_TIMEOUT, FLOW_END_REASON_IDLE_TIMEOUT, Flow, FlowKey,
        TimeVal,
    };
    use rsoftflowd::exporter::{Destination, ExportSocket};
    use rsoftflowd::packet_parser::ParsedPacket;

    #[test]
    fn maximum_lifetime_expiry_boundary() {
        let mut expiries = std::collections::BTreeMap::new();
        let param = rsoftflowd::common::FlowTrackParameters {
            maximum_lifetime: 60,
            udp_timeout: 300,
            ..Default::default()
        };

        let key = FlowKey::canonical(
            2,  // AF_INET
            17, // UDP
            "192.168.0.1".parse().unwrap(),
            "192.168.0.2".parse().unwrap(),
            1234,
            5678,
            0,
            0,
            [0; 6],
            [0; 6],
            &[],
            TrackLevel::Full,
        )
        .0;

        // Flow age equals maximum_lifetime (60 seconds)
        let mut flow_equal = Flow {
            flow_seq: 1,
            flow_start: TimeVal {
                tv_sec: 1000,
                tv_usec: 0,
            },
            flow_last: TimeVal {
                tv_sec: 1060,
                tv_usec: 0,
            },
            octets: [100, 0],
            packets: [1, 0],
            tcp_flags: [0, 0],
            tos: [0, 0],
            ip6_flowlabel: [0, 0],
            src_mac: [0; 6],
            dst_mac: [0; 6],
            flow_end_reason: FLOW_END_REASON_IDLE_TIMEOUT,
            key: std::sync::Arc::new(key.clone()),
            expiry_key: None,
            expiry_reason: ExpiryReason::General,
        };

        update_flow_expiry(&mut expiries, &param, &mut flow_equal);
        assert_ne!(flow_equal.expiry_reason, ExpiryReason::MaxLife);
        assert_ne!(flow_equal.flow_end_reason, FLOW_END_REASON_ACTIVE_TIMEOUT);

        // Flow age is 1 second older than maximum_lifetime (61 seconds)
        let mut flow_older = Flow {
            flow_seq: 2,
            flow_start: TimeVal {
                tv_sec: 1000,
                tv_usec: 0,
            },
            flow_last: TimeVal {
                tv_sec: 1061,
                tv_usec: 0,
            },
            octets: [100, 0],
            packets: [1, 0],
            tcp_flags: [0, 0],
            tos: [0, 0],
            ip6_flowlabel: [0, 0],
            src_mac: [0; 6],
            dst_mac: [0; 6],
            flow_end_reason: FLOW_END_REASON_IDLE_TIMEOUT,
            key: std::sync::Arc::new(key),
            expiry_key: None,
            expiry_reason: ExpiryReason::General,
        };

        update_flow_expiry(&mut expiries, &param, &mut flow_older);
        assert_eq!(flow_older.expiry_reason, ExpiryReason::MaxLife);
        assert_eq!(flow_older.flow_end_reason, FLOW_END_REASON_ACTIVE_TIMEOUT);
        assert_eq!(flow_older.expiry_key.unwrap().expires_at, 0);
    }

    #[test]
    fn test_flow_eviction_exports() {
        use byteorder::{BigEndian, ByteOrder};
        use rsoftflowd::capture::process_parsed_packet;
        use std::net::{Ipv4Addr, UdpSocket};

        for lookup_mode in [
            FlowLookupMode::Tree,
            FlowLookupMode::Hash,
            FlowLookupMode::HashTree,
        ] {
            let mut tracker = FlowTracker::new(5);
            tracker.set_flow_lookup(lookup_mode);

            let recv_socket =
                UdpSocket::bind("127.0.0.1:0").expect("Failed to bind UDP receiver socket");
            let recv_addr = recv_socket
                .local_addr()
                .expect("Failed to get local address");
            let send_socket =
                UdpSocket::bind("127.0.0.1:0").expect("Failed to bind UDP sender socket");
            send_socket
                .connect(recv_addr)
                .expect("Failed to connect to receiver socket");

            let targets = NetflowTarget {
                destinations: vec![Destination {
                    socket: ExportSocket::Udp(send_socket),
                    arg: recv_addr.to_string(),
                }],
                version: 5,
                is_loadbalance: false,
            };

            // Feed 6 different flows (ports 1001 to 1006)
            for port in 1001..=1006 {
                let parsed = ParsedPacket {
                    af: 2,       // AF_INET
                    protocol: 6, // TCP
                    src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                    dst_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
                    src_port: port,
                    dst_port: 80,
                    has_ports: true,
                    has_icmp: false,
                    outer_vlan_id: None,
                    vlan_id: 0,
                    src_mac: [0; 6],
                    dst_mac: [0; 6],
                    mpls_labels: vec![],
                    mpls_size: 0,
                    tcp_flags: 0x02,
                    tos: 0,
                    is_frag: false,
                    is_first: true,
                    ip6_flowlabel: 0,
                    frag_id: 0,
                    ip6_next_header: 0,
                    length: 40,
                    timestamp: TimeVal {
                        tv_sec: 1600000000,
                        tv_usec: 0,
                    },
                };
                process_parsed_packet(&mut tracker, parsed, true, &targets, 1);
            }

            // The batch is over: the table is brought back to -m, and the flows
            // that leave are exported (here and with expire_all_flows(), all 6).
            expire_over_limit(&mut tracker, &targets, ExpireMode::Forced, 1);
            assert!(tracker.flows.len() <= 5);
            expire_all_flows(&mut tracker, &targets, 1);

            recv_socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut total_records = 0;
            let mut buf = [0u8; 2048];

            while let Ok((len, _)) = recv_socket.recv_from(&mut buf) {
                if len >= 24 {
                    let count = BigEndian::read_u16(&buf[2..4]) as usize;
                    total_records += count;
                }
            }

            assert_eq!(
                total_records, 6,
                "Expected 6 flow records exported for mode {:?}, got {}",
                lookup_mode, total_records
            );
            assert_eq!(tracker.param.flows_expired, 6);
        }
    }
}
