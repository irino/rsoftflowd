// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2002 Damien Miller <djm@mindrot.org>
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

#![forbid(unsafe_code)]
use rsoftflowd::flow::flow_table_report;
use std::io::Write;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::os::unix::net::UnixListener;
use std::sync::atomic::Ordering;
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rsoftflowd::cache::run::{LayoutRun, LayoutRunEncoder};
use rsoftflowd::capture::{
    CaptureStart, FileSource, PacketEvent, RawPacket, interface_mac, layout_cb,
    select_observed_packet, setup_packet_capture, spawn_psamp_receiver,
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
use rsoftflowd::opts::{
    RsoftflowdArgs, apply_timeouts, parse_boot_time_reinit, parse_interface_spec, parse_mac_address,
};
use rsoftflowd::packet_parser::ParsedPacket;
use rsoftflowd::stats::{
    load_protocol_names, render_layout_statistics, render_layout_statistics_body, render_timeouts,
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
    mut param: FlowTrackParameters,
    targets: NetflowTarget,
    want_v6: bool,
    ctl_path: Option<String>,
    control_listener: Option<UnixListener>,
    pcap_file_mode: bool,
    pcap_stats: Arc<Mutex<Option<(u64, u64, u64)>>>,
    packet_rx: std::sync::mpsc::Receiver<PacketEvent>,
    pidfile_path: Option<String>,
    boottime: libc::clock_t,
    cmd_rx: std::sync::mpsc::Receiver<ControlCommand>,
    mut file_source: Option<FileSource>,
    mut selection_processes: Vec<rsoftflowd::selector::SelectionProcess>,
    mut layout_run: LayoutRun,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut stop_gather = false;
    // The parsed packet that every packet is written into, as C passes one flow structure.
    let mut scratch = ParsedPacket::default();
    // As C: 1 after an error that ended the run, otherwise 0.
    let mut exit_status = 0;
    let mut expiry_wakeup: Option<Instant> = None;
    let pid = std::process::id();
    let prefix = format!("softflowd[{}]: ", pid);

    loop {
        // Handle control commands
        while let Ok(cmd) = cmd_rx.try_recv() {
            match cmd {
                ControlCommand::Statistics { resp } => {
                    let st = *pcap_stats.lock().unwrap();
                    rsoftflowd::exporter::export_worker::merge_counters(&mut param);
                    let stats_str = render_layout_statistics(&param, st, layout_run.summary());
                    let _ = resp.send(format!("{}{}", prefix, stats_str));
                }
                ControlCommand::DumpFlows { resp } => {
                    let dump_str = layout_run.dump();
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
                    let count = layout_run.expire(ExpireMode::All, &targets, &mut param);
                    let _ = resp.send(format!("{}Expired {} flows.\n", prefix, count));
                }
                ControlCommand::DeleteAll { resp } => {
                    let count = layout_run.summary().active_flows;
                    layout_run.table.clear();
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
                    let timeouts_str = render_timeouts(&param);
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
                layout_run.summary().active_flows,
                param.total_packets
            );
        }

        // Process incoming packet events
        let mut packets_processed_this_loop = 0;
        let mut channel_disconnected = false;
        let mut read_error: Option<String> = None;
        // As pcap_dispatch(max_flows) of C: a batch is at most `-m` packets.  With
        // -r the batch is complete unless the file ends, so that it does not
        // depend on the speed of the capture thread.
        let batch_limit = param.max_flows as usize;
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
                            if select_observed_packet(&mut param, &mut selection_processes, &raw) {
                                layout_cb(
                                    &mut param,
                                    &mut layout_run,
                                    &mut scratch,
                                    &raw,
                                    want_v6,
                                    &targets,
                                );
                            }
                        }
                        packets_processed_this_loop += 1;
                        if packets_processed_this_loop >= batch_limit {
                            break;
                        }
                    }
                    Err(pcap::Error::NoMorePackets) => {
                        // The statistics of a file are read once, at its end.
                        if let Ok(st) = source.capture.stats() {
                            *pcap_stats.lock().unwrap() =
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
            let next = if pcap_file_mode {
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
                        if select_observed_packet(&mut param, &mut selection_processes, &raw) {
                            layout_cb(
                                &mut param,
                                &mut layout_run,
                                &mut scratch,
                                &raw,
                                want_v6,
                                &targets,
                            );
                        }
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

        // Over -m after the batch, or a flow is due: scan, and force-expire the
        // oldest flows over -m, exporting them together, as C does.
        // As C: the expiry is looked at when poll() returns, that is, when a packet
        // came or the timeout that next_expire() gave has passed.
        let timed_out = expiry_wakeup.is_some_and(|w| Instant::now() >= w);
        // After a read error C leaves the loop at once: no expiry follows.
        let (flows_held, flow_is_due) = (layout_run.table.flows.len(), layout_run.due(&param));
        if read_error.is_none()
            && (flows_held > param.max_flows as usize
                || ((packets_processed_this_loop > 0 || timed_out) && flow_is_due))
        {
            let mode = if pcap_file_mode {
                ExpireMode::Forced
            } else {
                ExpireMode::Normal
            };
            layout_run.expire_over_limit(mode, &targets, &mut param);
        }

        // The next timeout of poll(), computed again after every round (C).
        if packets_processed_this_loop > 0 || timed_out || expiry_wakeup.is_none() {
            let wait = layout_run.next_expire(&param);
            expiry_wakeup = wait.map(|ms| Instant::now() + Duration::from_millis(ms));
        }

        // The templates are sent again while there is no data.  With -M the export thread
        // does it.
        if param.is_psamp {
            send_psamp_idle_template(&targets, &param);
        } else {
            layout_run.send_idle_template(&targets, &mut param);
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
                layout_run.expire(ExpireMode::All, &targets, &mut param);
            }
            // -M: everything that was handed over is sent before the counters are read.
            rsoftflowd::exporter::export_worker::finish(&mut param);
            // As C: the statistics go to stdout only when a file is read (-r),
            // not at the end of a live capture.
            if pcap_file_mode {
                let st = *pcap_stats.lock().unwrap();
                let final_stats = render_layout_statistics_body(&param, st, layout_run.summary());
                print!("{}", final_stats);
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

    if param.gauge_clock {
        let total_clocks = cpu_clock() - boottime;
        eprintln!("cpu clocks: {}", total_clocks);
        if param.use_thread {
            eprintln!("cpu clocks (export): n/a with threaded export");
        } else {
            eprintln!(
                "cpu clocks (export): {} ({} calls)",
                param.export_clocks, param.export_calls
            );
        }
    }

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

    // The one Observation Point of the configuration file.
    if let Some(id) = config
        .iter()
        .flat_map(|c| &c.observation_point)
        .find_map(|p| p.observation_domain_id)
    {
        param.observation_domain_id = id;
    }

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

    let is_ntopng = args.netflow_version.to_lowercase() == "ntopng";
    let is_psamp = args.netflow_version.to_lowercase() == "psamp";
    let version = export_version(&args);
    param.is_psamp = is_psamp;
    let want_v6 = args.always_v6
        || std::iter::once(&args)
            .chain(&args.more_exporters)
            .any(|a| matches!(export_version(a), 9 | 10));
    let splits = config
        .as_ref()
        .map(rsoftflowd::config::apply::path_splits)
        .unwrap_or_default();

    let path_layout = config
        .as_ref()
        .and_then(rsoftflowd::config::apply::path_layout);
    let layout_run = match path_layout.as_ref() {
        Some(layout) => {
            let split = splits.first().copied().unwrap_or(true);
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
            let max_num_label = args.max_num_label.unwrap_or(0) as u8;
            let opts = rsoftflowd::cache::layout::preset::PresetOptions {
                track_level,
                bi_flag: args.bidirection,
                time_format,
                max_num_label,
                // PSAMP exports the packets themselves: its table stays empty.
                version: if is_psamp { 10 } else { version as u16 },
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

    // -F, or flowLookup of the configuration file, which the tracker has taken.
    let mut layout_run = layout_run;
    layout_run.set_flow_lookup(param.flow_lookup);
    layout_run.set_packet_limits(
        args.max_packet_size,
        args.max_l4_payload_size.map(|size| size as usize),
    );

    // The encoders of the other Exporting Processes.  `check_layout()` has seen that there
    // is a cacheLayout when there are some.
    let mut more_encoders = Vec::new();
    for (more, &split) in args.more_exporters.iter().zip(splits.iter().skip(1)) {
        validate_exporter_options(more);
        let Some(layout) = path_layout.as_ref() else {
            break;
        };
        let version = export_version(more);
        let encoder = if more.netflow_version == "ntopng" {
            Ok(LayoutRunEncoder::Ntopng(Some(layout.clone())))
        } else {
            LayoutRun::encoder(layout, version as u16, split)
        };
        let max_l4 = more
            .max_l4_payload_size
            .map_or(IPFIX_SOFTFLOWD_MAX_L4_PAYLOAD_SIZE, |size| size as usize);
        match encoder {
            Ok(LayoutRunEncoder::Template(mut encoder)) => {
                encoder.if_index = u32::from(if_index);
                encoder.max_payload = Some(max_l4);
                more_encoders.push(LayoutRunEncoder::Template(encoder));
            }
            Ok(LayoutRunEncoder::Fixed(mut encoder)) => {
                encoder.if_index = u32::from(if_index);
                encoder.max_packet_size = more.max_packet_size;
                encoder.max_l4_payload = more.max_l4_payload_size.map(|size| size as usize);
                more_encoders.push(LayoutRunEncoder::Fixed(encoder));
            }
            Ok(encoder) => more_encoders.push(encoder),
            Err(e) => {
                eprintln!("rsoftflowd: cannot use the configuration file: {e}");
                std::process::exit(1);
            }
        }
    }

    let mut targets = NetflowTarget {
        destinations: Vec::new(),
        version,
        is_loadbalance: args.load_balance,
    };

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

    let pcap_stats = Arc::new(Mutex::new(None));
    let (packet_tx, packet_rx) = channel::<PacketEvent>();

    let capture_dev = if let Some(ref if_spec) = args.interface {
        let (_, name) = parse_interface_spec(if_spec);
        if name.is_empty() {
            eprintln!("Wrong interface is specified.\n");
            std::process::exit(1);
        }
        Some(name)
    } else {
        None
    };

    // The source is opened before the daemonization and before the privileges
    // are dropped, as the C version does.  The thread that reads it is started
    // after the daemonization and the start-up log lines below (a thread does not
    // survive a fork).
    // As C: -R is the source only when neither -i nor -r is given.  Otherwise its socket
    // stays bound (in `rsock`) and is not read.
    let (pcap_file_mode, file_source, start_capture, linktype): (
        bool,
        Option<FileSource>,
        CaptureStart,
        i32,
    ) = if let Some(socket) = rsock
        .as_ref()
        .filter(|_| args.interface.is_none() && args.pcap_file.is_none())
    {
        let socket = socket
            .try_clone()
            .expect("Failed to duplicate the PSAMP receive socket");
        (
            false,
            None,
            Box::new(move || spawn_psamp_receiver(socket, packet_tx, &GRACEFUL_SHUTDOWN)),
            rsoftflowd::packet_parser::DLT_EN10MB,
        )
    } else {
        setup_packet_capture(
            &args,
            capture_dev.as_deref(),
            track_level,
            param.max_num_label,
            args.full_transport_header_check,
            packet_tx,
            pcap_stats.clone(),
            &GRACEFUL_SHUTDOWN,
        )
    };

    let mut selection_processes = Vec::new();
    if let Some(ref cfg) = config {
        match rsoftflowd::selector::build(cfg) {
            Ok(mut processes) => {
                // Only the Selection Process on the path sees the packets.
                if let Ok(path) = rsoftflowd::config::pipeline::resolve(cfg) {
                    processes.retain(|p| p.name() == path.selection_process);
                }
                for proc in &mut processes {
                    if let Err(e) = proc.set_datalink(linktype) {
                        eprintln!("{e}");
                        std::process::exit(1);
                    }
                }
                selection_processes = processes;
            }
            Err(errors) => {
                for e in errors {
                    eprintln!("{e}");
                }
                std::process::exit(1);
            }
        }
    }

    // As C: with ethernet-level tracking and no -H, the direction MAC is that of the capture
    // interface.
    if track_level >= TrackLevel::FullVlanEther
        && !param.direction_mac_set
        && let Some(ref dev) = capture_dev
    {
        if let Some(mac) = interface_mac(dev) {
            param.direction_mac = Some(mac);
            param.direction_mac_set = true;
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
        flow_table_report(param.flow_lookup, param.max_flows);
    }

    daemonize_and_init_log(&args);
    let pidfile_path = resolve_and_write_pidfile(&args);
    // The destinations are resolved and their sockets are made before the privileges are
    // dropped: the root directory of the daemon will be empty.
    setup_export_targets(&args, &mut targets, is_ntopng, &param.exporter_addrs);
    if let Some(layout) = path_layout.as_ref() {
        for (more, encoder) in args.more_exporters.iter().zip(more_encoders) {
            let is_ntopng = more.netflow_version == "ntopng";
            let exporter_addrs = resolve_exporter_addrs(more);
            let mut targets = NetflowTarget {
                destinations: Vec::new(),
                version: export_version(more),
                is_loadbalance: more.load_balance,
            };
            setup_export_targets(more, &mut targets, is_ntopng, &exporter_addrs);
            layout_run.add_exporting_process(
                layout,
                &param.exporter_addrs,
                ExportingProcess {
                    encoder,
                    targets,
                    clock: LayoutClock::with_settings(template_settings(more)),
                    state: ExportState::new(exporter_addrs),
                },
            );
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
    let cap_src = args
        .pcap_file
        .as_deref()
        .unwrap_or_else(|| args.interface.as_deref().unwrap_or(""));
    let more_addresses = args
        .more_exporters
        .iter()
        .flat_map(|more| more.collector.iter().flat_map(|list| list.split(',')));
    for arg in targets
        .destinations
        .iter()
        .map(|dest| dest.arg.as_str())
        .chain(more_addresses)
    {
        // The argument of -n may have no port: show the one that is used.
        let shown = rsoftflowd::cli_errors::normalize_collector_addr(arg)
            .unwrap_or_else(|| arg.to_string());
        let (host, serv) = shown.rsplit_once(':').unwrap_or((shown.as_str(), ""));
        let host = host.trim_start_matches('[').trim_end_matches(']');
        log::info!("Exporting flows from {} to [{}]:{}", cap_src, host, serv);
    }
    // As C: the boot time (SysUptime) is the time of the start of the main loop.
    param.system_boot_time = TimeVal::now();
    // The threads are started here, after the fork of the daemonization.  With -M the export
    // thread takes the sockets (PSAMP sends from the packet path, so it has none).
    if param.use_thread && !is_psamp {
        rsoftflowd::exporter::export_worker::start_layout(&mut layout_run, &mut targets, &param);
    }
    start_capture();
    if let Some(ref listener) = control_listener
        && let Err(e) = spawn_control_server(listener, cmd_tx)
    {
        eprintln!("Failed to start the control socket thread: {e}");
        std::process::exit(1);
    }

    run_main_loop(
        param,
        targets,
        want_v6,
        ctl_path,
        control_listener,
        pcap_file_mode,
        pcap_stats,
        packet_rx,
        pidfile_path,
        boottime,
        cmd_rx,
        file_source,
        selection_processes,
        layout_run,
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
