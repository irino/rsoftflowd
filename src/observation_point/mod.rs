// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2002 Damien Miller <djm@mindrot.org>
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The input of an Observation Point (RFC 6728): a live interface or a pcap file.

use crate::capture::{PacketEvent, RawPacketEvent};
use crate::common::{TimeVal, TrackLevel};
use crate::opts::RsoftflowdArgs;
use crate::packet_parser::datalink_supported;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::thread;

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
    source: usize,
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
                            source,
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
                            source,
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

/// Several files read as one input, the oldest packet first.
pub struct MergedFiles {
    files: Vec<MergedFile>,
}

struct MergedFile {
    source: usize,
    file: FileSource,
    stats: SharedPcapStats,
    /// The next packet of the file.
    next: Option<RawPacketEvent>,
    ended: bool,
}

impl MergedFiles {
    /// Each item is the index of the input, the file and where its statistics go.
    pub fn new(files: Vec<(usize, FileSource, SharedPcapStats)>) -> Self {
        MergedFiles {
            files: files
                .into_iter()
                .map(|(source, file, stats)| MergedFile {
                    source,
                    file,
                    stats,
                    next: None,
                    ended: false,
                })
                .collect(),
        }
    }

    /// The oldest of the next packets of the files; `None` when all have ended.  Packets of
    /// the same time are given in the order of the files.
    pub fn next_packet(&mut self) -> Result<Option<RawPacketEvent>, String> {
        for merged in &mut self.files {
            if merged.ended || merged.next.is_some() {
                continue;
            }
            match merged.file.capture.next_packet() {
                Ok(packet) => {
                    #[allow(clippy::unnecessary_cast)]
                    let timestamp = TimeVal {
                        tv_sec: packet.header.ts.tv_sec as i64,
                        tv_usec: packet.header.ts.tv_usec as i32,
                    };
                    merged.next = Some(RawPacketEvent {
                        source: merged.source,
                        linktype: merged.file.linktype,
                        data: packet.data.to_vec(),
                        caplen: packet.header.caplen,
                        orig_len: packet.header.len,
                        timestamp,
                    });
                }
                Err(pcap::Error::NoMorePackets) => {
                    merged.ended = true;
                    if let Ok(st) = merged.file.capture.stats() {
                        *merged.stats.lock().unwrap() =
                            Some((st.received as u64, st.dropped as u64, st.if_dropped as u64));
                    }
                }
                Err(e) => return Err(e.to_string()),
            }
        }
        let oldest = self
            .files
            .iter_mut()
            .filter(|merged| merged.next.is_some())
            .min_by_key(|merged| {
                merged
                    .next
                    .as_ref()
                    .map(|p| (p.timestamp.tv_sec, p.timestamp.tv_usec))
            });
        Ok(oldest.and_then(|merged| merged.next.take()))
    }
}

/// received, dropped, dropped by the interface
pub type SharedPcapStats = Arc<Mutex<Option<(u64, u64, u64)>>>;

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
