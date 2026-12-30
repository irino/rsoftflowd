// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2002 Damien Miller <djm@mindrot.org>
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

use crate::common::{FlowTrackParameters, TimeVal, TrackLevel};
#[cfg(feature = "softflowd_compat")]
pub use crate::compat::capture::{flow_cb, process_parsed_packet, process_raw_packet};
use crate::exporter::NetflowTarget;
use crate::exporter::psamp::{PsampReceiver, send_psamp};
use crate::opts::RsoftflowdArgs;
use crate::packet_parser::{ParseError, ParsedPacket, datalink_supported, parse_packet_into};
use crate::selector::SelectionProcess;
use std::net::UdpSocket;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::thread;

#[derive(Debug)]
pub struct RawPacketEvent {
    pub linktype: i32,
    pub data: Vec<u8>,
    pub caplen: u32,
    pub orig_len: u32,
    pub timestamp: TimeVal,
}

#[derive(Debug)]
pub enum PacketEvent {
    Raw(RawPacketEvent),
    /// Reading the file failed, for example because of a damaged record header.
    /// C: pcap_dispatch() returns -1.
    ReadError(String),
}

/// A pcap file that the main thread reads itself, packet by packet, without a
/// capture thread, a channel and a copy of each packet.
///
/// Only a regular file is read this way: reading a FIFO or a terminal blocks, and the
/// main thread must go on with the timers and the control socket (C waits with poll()).
pub struct FileSource {
    pub capture: pcap::Capture<pcap::Offline>,
    pub linktype: i32,
}

/// The text of an error of libpcap, as `pcap_geterr()` gives it: the crate writes "libpcap error:" before it.
fn pcap_message(e: &pcap::Error) -> String {
    match e {
        pcap::Error::PcapError(text) => text.clone(),
        other => other.to_string(),
    }
}

/// As C (capture.c, setup_packet_capture()): a data link type that is not read is
/// reported before the filter is applied, and the program exits with 1.
fn check_datalink(linktype: i32) {
    if !datalink_supported(linktype) {
        eprintln!("Unsupported datalink type {}", linktype);
        std::process::exit(1);
    }
}

/// Starts a thread of the program (see `setup_packet_capture()`).
pub type CaptureStart = Box<dyn FnOnce() + Send>;

/// Opens the packet capture source (live interface or PCAP file) and applies BPF
/// filters.  The thread that reads it is not started: the caller calls the returned
/// `CaptureStart` when it has daemonized (a thread does not survive a fork), dropped
/// the privileges and written its start-up log lines, so that no packet, and not the
/// end of a file, is seen before them.
///
/// Original: capture.c (`setup_packet_capture()`)
#[allow(clippy::too_many_arguments)]
pub fn setup_packet_capture(
    args: &RsoftflowdArgs,
    capture_dev: Option<&str>,
    _track_level: TrackLevel,
    _max_num_label: u8,
    _full_l4hdr: bool,
    packet_tx: Sender<PacketEvent>,
    pcap_stats: Arc<Mutex<Option<(u64, u64, u64)>>>,
    graceful_shutdown: &'static AtomicBool,
) -> (bool, Option<FileSource>, CaptureStart, i32) {
    let pcap_file_mode = args.pcap_file.is_some();
    let regular_file = args
        .pcap_file
        .as_deref()
        .is_some_and(|path| std::fs::metadata(path).is_ok_and(|m| m.is_file()));
    let bpf_expression = if !args.bpf_expression.is_empty() {
        Some(args.bpf_expression.join(" "))
    } else {
        None
    };

    let mut pcap_file_capture = None;
    let mut pcap_device_capture = None;

    let capture_linktype = if let Some(ref file_path) = args.pcap_file {
        match pcap::Capture::from_file(file_path) {
            Ok(mut capture) => {
                let lt = capture.get_datalink().0;
                check_datalink(lt);
                if let Some(ref filter) = bpf_expression {
                    log::info!("Applying BPF filter: \"{}\"", filter);
                    if let Err(e) = capture.filter(filter, true) {
                        eprintln!("pcap_compile(\"{}\"): {}", filter, pcap_message(&e));
                        std::process::exit(1);
                    }
                }
                pcap_file_capture = Some(capture);
                lt
            }
            Err(e) => {
                eprintln!("pcap_open_offline({}): {}", file_path, pcap_message(&e));
                std::process::exit(1);
            }
        }
    } else if let Some(dev_name) = capture_dev {
        if dev_name.is_empty() {
            eprintln!("Wrong interface is specified.\n");
            std::process::exit(1);
        }
        let snaplen = args.capture_length.unwrap_or(256) as i32;
        let mut builder = match pcap::Capture::from_device(dev_name) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("pcap_create: {}", pcap_message(&e));
                std::process::exit(1);
            }
        }
        .snaplen(snaplen)
        // The read times out every second, so that the libpcap counters are
        // refreshed when no packet comes (immediate mode: no delay for packets).
        .timeout(1000)
        .promisc(!args.no_promisc);

        // As C: the buffer size of libpcap (2 MiB) unless -B is given.
        if let Some(buf_size) = args.buffer_size {
            builder = builder.buffer_size(buf_size as i32);
        }
        builder = builder.immediate_mode(true);
        let mut capture = match builder.open() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("pcap_activate: {}", pcap_message(&e));
                std::process::exit(1);
            }
        };
        let lt = capture.get_datalink().0;
        check_datalink(lt);

        if let Some(ref filter) = bpf_expression {
            log::info!("Applying BPF filter: \"{}\"", filter);
            if let Err(e) = capture.filter(filter, true) {
                eprintln!("pcap_compile(\"{}\"): {}", filter, pcap_message(&e));
                std::process::exit(1);
            }
        }
        pcap_device_capture = Some(capture);
        lt
    } else {
        eprintln!("Must specify either a live interface (-i) or offline pcap file (-r)\n");
        std::process::exit(1);
    };

    // A regular file is read by the main thread, see FileSource.
    let file_source = if regular_file {
        pcap_file_capture.take().map(|capture| FileSource {
            linktype: capture.get_datalink().0,
            capture,
        })
    } else {
        None
    };

    let mut start: CaptureStart = Box::new(|| {});
    if let Some(mut capture) = pcap_file_capture {
        let linktype = capture.get_datalink().0;
        let packet_tx_clone = packet_tx.clone();
        let pcap_stats_clone = pcap_stats.clone();
        let graceful_shutdown_clone = graceful_shutdown;

        let capture_thread = move || {
            log::debug!("Packet capture thread started.");
            loop {
                if graceful_shutdown_clone.load(std::sync::atomic::Ordering::SeqCst) {
                    log::debug!("Packet capture thread shutting down.");
                    break;
                }
                match capture.next_packet() {
                    Ok(raw_packet) => {
                        let caplen = raw_packet.header.caplen;
                        let len = raw_packet.header.len;
                        #[allow(clippy::unnecessary_cast)]
                        let timestamp = TimeVal {
                            tv_sec: raw_packet.header.ts.tv_sec as i64,
                            tv_usec: raw_packet.header.ts.tv_usec as i32,
                        };
                        let data = raw_packet.data.to_vec();

                        // The statistics of a file are read once, at its end: libpcap has
                        // none for a file, so a call for each packet only builds an error.
                        let raw_event = RawPacketEvent {
                            linktype,
                            data,
                            caplen,
                            orig_len: len,
                            timestamp,
                        };
                        let _ = packet_tx_clone.send(PacketEvent::Raw(raw_event));
                    }
                    Err(pcap::Error::NoMorePackets) => {
                        if let Ok(st) = capture.stats() {
                            let mut s = pcap_stats_clone.lock().unwrap();
                            *s =
                                Some((st.received as u64, st.dropped as u64, st.if_dropped as u64));
                        }
                        log::info!("Shutting down after pcap EOF");
                        break;
                    }
                    Err(e) => {
                        let _ = packet_tx_clone.send(PacketEvent::ReadError(e.to_string()));
                        break;
                    }
                }
            }
            log::debug!("Packet capture thread exited.");
        };
        start = Box::new(move || {
            thread::spawn(capture_thread);
        });
    } else if let Some(mut capture) = pcap_device_capture {
        let linktype = capture.get_datalink().0;
        let packet_tx_clone = packet_tx.clone();
        let pcap_stats_clone = pcap_stats.clone();

        let capture_thread = move || {
            let mut last_stats = std::time::Instant::now() - std::time::Duration::from_secs(2);
            refresh_pcap_stats(&mut capture, &pcap_stats_clone, &mut last_stats);
            loop {
                if graceful_shutdown.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                match capture.next_packet() {
                    Ok(raw_packet) => {
                        let caplen = raw_packet.header.caplen;
                        let len = raw_packet.header.len;
                        #[allow(clippy::unnecessary_cast)]
                        let timestamp = TimeVal {
                            tv_sec: raw_packet.header.ts.tv_sec as i64,
                            tv_usec: raw_packet.header.ts.tv_usec as i32,
                        };
                        let data = raw_packet.data.to_vec();

                        refresh_pcap_stats(&mut capture, &pcap_stats_clone, &mut last_stats);

                        let raw_event = RawPacketEvent {
                            linktype,
                            data,
                            caplen,
                            orig_len: len,
                            timestamp,
                        };
                        let _ = packet_tx_clone.send(PacketEvent::Raw(raw_event));
                    }
                    Err(_) => {
                        // A timeout: keep the counters of the control socket current.
                        refresh_pcap_stats(&mut capture, &pcap_stats_clone, &mut last_stats);
                        continue;
                    }
                }
            }
        };
        start = Box::new(move || {
            thread::spawn(capture_thread);
        });
    } else if file_source.is_none() {
        log::error!("Must specify either a live interface (-i) or offline pcap file (-r)");
        std::process::exit(1);
    }

    (pcap_file_mode, file_source, start, capture_linktype)
}

/// Starts the thread that reads the PSAMP datagrams of `-R` and passes each packet on as a
/// captured Ethernet packet.  The thread is started after the daemonization, because a
/// thread does not survive a fork.
///
/// Original: psamp.c (`recv_psamp()`), called from the main loop of softflowd.c
pub fn spawn_psamp_receiver(
    socket: UdpSocket,
    packet_tx: Sender<PacketEvent>,
    graceful_shutdown: &'static AtomicBool,
) {
    // The read times out, so that a shutdown request is seen when no datagram comes.
    let _ = socket.set_read_timeout(Some(std::time::Duration::from_millis(200)));
    thread::spawn(move || {
        // RFC 7011 section 10: any IPFIX message, whatever --max-l4-payload-size is.  The
        // Length field of the header has 16 bits.
        let mut buf = vec![0u8; usize::from(u16::MAX)];
        let mut receiver = PsampReceiver::new();
        while !graceful_shutdown.load(std::sync::atomic::Ordering::SeqCst) {
            match socket.recv_from(&mut buf) {
                Ok((received, from)) => {
                    let input = receiver.receive(&buf[..received], from);
                    if let Some(why) = input.discarded {
                        log::warn!("recv_psamp: from {from}: {why}");
                    }
                    if let Some(gap) = input.gap {
                        log::warn!("recv_psamp: {gap}");
                    }
                    // RFC 7011 section 9: note the elements that are not understood.
                    for (pen, id) in input.ignored {
                        log::warn!(
                            "recv_psamp: from {from}: Information Element {id} (enterprise \
                             {pen}) is ignored"
                        );
                    }
                    for frame in input.frames {
                        let raw_event = RawPacketEvent {
                            linktype: 1, // LINKTYPE_ETHERNET
                            caplen: frame.data.len() as u32,
                            orig_len: frame.orig_len,
                            timestamp: frame.timestamp,
                            data: frame.data,
                        };
                        let _ = packet_tx.send(PacketEvent::Raw(raw_event));
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => {
                    eprintln!("recv: {e}");
                    log::error!("recv_psamp error");
                    thread::sleep(std::time::Duration::from_millis(100));
                }
            }
        }
    });
}

/// A packet that the caller owns, read from the capture without a copy.
pub struct RawPacket<'a> {
    pub linktype: i32,
    pub data: &'a [u8],
    pub caplen: u32,
    pub orig_len: u32,
    pub timestamp: TimeVal,
}

/// Auto-detects the MAC address of an interface, for the direction of the flows (`-H`).
///
/// It is `None` for an interface that has no Ethernet address, as a tunnel or the "any"
/// interface (and for a name that is not an interface).
///
/// Original: capture.c, `get_interface_mac()`.
pub fn interface_mac(ifname: &str) -> Option<[u8; 6]> {
    let interfaces = nix::ifaddrs::getifaddrs().ok()?;
    for interface in interfaces {
        if interface.interface_name != ifname {
            continue;
        }
        let Some(link) = interface.address.as_ref().and_then(|a| a.as_link_addr()) else {
            continue;
        };
        // As C on Linux: only an interface of the type Ethernet (ARPHRD_ETHER).
        #[cfg(target_os = "linux")]
        if link.hatype() != 1 {
            continue;
        }
        if let Some(mac) = link.addr() {
            return Some(mac);
        }
    }
    None
}

/// Runs the Selection Processes on an observed packet, before it goes to [`flow_cb`].
///
/// A packet that is not selected is counted in `unselected_packets` and in nothing else, so
/// that `-s` samples the selected packets only.  As for `-s`, `-a` takes the time of the first
/// packet that is observed, selected or not.
pub fn select_observed_packet<T: AsMut<FlowTrackParameters>>(
    tracker: &mut T,
    processes: &mut [SelectionProcess],
    raw: &RawPacket<'_>,
) -> bool {
    let secs = raw.timestamp.tv_sec as u64;
    let usecs = raw.timestamp.tv_usec as u32;
    if processes
        .iter_mut()
        .all(|process| process.select(secs, usecs, raw.data))
    {
        return true;
    }
    if tracker.as_mut().adjust_time
        && tracker.as_mut().total_packets == 0
        && tracker.as_mut().non_sampled_packets == 0
        && tracker.as_mut().unselected_packets == 0
    {
        tracker.as_mut().system_boot_time = raw.timestamp;
    }
    tracker.as_mut().unselected_packets += 1;
    false
}

/// As `flow_cb()`, for a Layout: the packet is counted in its flow table.
pub fn layout_cb<T: AsMut<FlowTrackParameters>>(
    tracker: &mut T,
    layout: &mut crate::cache::layout::run::LayoutRun,
    scratch: &mut ParsedPacket,
    raw: &RawPacket<'_>,
    want_v6: bool,
    targets: &NetflowTarget,
) {
    tracker.as_mut().last_packet_time = raw.timestamp;
    packet_cb(
        tracker,
        scratch,
        raw,
        want_v6,
        targets,
        |tracker, parsed| {
            layout.count(parsed, tracker.as_mut());
        },
    );
}

/// What `flow_cb()` does before a parsed packet is tracked: the boot time, the sampling, the
/// counters, PSAMP, and the parse.  `track` is given each packet that is to be tracked.
pub(crate) fn packet_cb<T: AsMut<FlowTrackParameters>>(
    tracker: &mut T,
    scratch: &mut ParsedPacket,
    raw: &RawPacket<'_>,
    want_v6: bool,
    targets: &NetflowTarget,
    mut track: impl FnMut(&mut T, &ParsedPacket),
) {
    // As C: the boot time is the time of the start, and only -a takes the time of the first
    // packet instead.  (-I is looked at when the expiry is scanned.)
    if tracker.as_mut().adjust_time
        && tracker.as_mut().total_packets == 0
        && tracker.as_mut().non_sampled_packets == 0
        && tracker.as_mut().unselected_packets == 0
    {
        tracker.as_mut().system_boot_time = raw.timestamp;
    }

    // Sampling
    if tracker.as_mut().sample_rate > 0
        && !(tracker.as_mut().total_packets + tracker.as_mut().non_sampled_packets)
            .is_multiple_of(tracker.as_mut().sample_rate as u64)
    {
        tracker.as_mut().non_sampled_packets += 1;
        return;
    }

    tracker.as_mut().total_packets += 1;
    tracker.as_mut().last_packet_time = raw.timestamp;

    if tracker.as_mut().is_psamp {
        send_psamp(
            raw.data,
            raw.caplen,
            raw.timestamp,
            targets,
            tracker.as_mut().total_packets,
            tracker.as_mut(),
        );
        return;
    }

    match parse_packet_into(
        raw.linktype,
        raw.data,
        raw.caplen,
        raw.orig_len,
        tracker.as_mut().track_level,
        tracker.as_mut().full_l4hdr_check,
        raw.timestamp,
        scratch,
    ) {
        Ok(()) => {
            if !want_v6 && scratch.af == 10 {
                tracker.as_mut().non_ip_packets += 1;
                tracker.as_mut().total_packets -= 1;
                return;
            }
            track(tracker, scratch);
        }
        Err(ParseError::NonIp) => {
            tracker.as_mut().non_ip_packets += 1;
            tracker.as_mut().total_packets -= 1;
        }
        Err(ParseError::TooShort) => {
            tracker.as_mut().bad_packets += 1;
        }
        Err(ParseError::TooShortV6) => {
            // C decides by the family of the datalink header: without -6 an IPv6
            // packet is not IP, however short it is.
            if want_v6 {
                tracker.as_mut().bad_packets += 1;
            } else {
                tracker.as_mut().non_ip_packets += 1;
                tracker.as_mut().total_packets -= 1;
            }
        }
    }
}

/// received, dropped, dropped by the interface
type SharedPcapStats = Arc<Mutex<Option<(u64, u64, u64)>>>;

/// Copy the libpcap counters for the control socket and the final statistics, at
/// most once a second (the call is a system call).
fn refresh_pcap_stats(
    capture: &mut pcap::Capture<pcap::Active>,
    shared: &SharedPcapStats,
    last: &mut std::time::Instant,
) {
    if last.elapsed() < std::time::Duration::from_secs(1) {
        return;
    }
    *last = std::time::Instant::now();
    if let Ok(st) = capture.stats() {
        *shared.lock().unwrap() =
            Some((st.received as u64, st.dropped as u64, st.if_dropped as u64));
    }
}
