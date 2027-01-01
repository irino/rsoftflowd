// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2002 Damien Miller <djm@mindrot.org>
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

use crate::common::{FlowTrackParameters, TimeVal};
#[cfg(feature = "softflowd_compat")]
pub use crate::compat::capture::{flow_cb, process_parsed_packet, process_raw_packet};
use crate::exporter::NetflowTarget;
use crate::exporter::psamp::{PsampReceiver, send_psamp};
pub use crate::observation_point::{CaptureStart, FileSource, setup_packet_capture};
use crate::packet_parser::{ParseError, ParsedPacket, parse_packet_into};
use crate::selector::SelectionProcess;
use std::net::UdpSocket;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::Sender;
use std::thread;

#[derive(Debug)]
pub struct RawPacketEvent {
    /// The index of the input that the packet was read from.
    pub source: usize,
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
                            source: 0,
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
pub fn count_selections<T: AsMut<FlowTrackParameters>>(
    tracker: &mut T,
    processes: &mut [SelectionProcess],
    raw: &RawPacket<'_>,
    mut selected_by: impl FnMut(&mut T),
) {
    if processes.is_empty() {
        selected_by(tracker);
        return;
    }
    let secs = raw.timestamp.tv_sec as u64;
    let usecs = raw.timestamp.tv_usec as u32;
    // Every Selection Process sees every packet: each has its own states.
    let mut selected = false;
    for process in processes {
        if process.select(secs, usecs, raw.data) {
            selected = true;
            let param = tracker.as_mut();
            param.selection_sequence = process.sequence_id;
            param.digests = process.digests();
            selected_by(tracker);
        }
    }
    if selected {
        return;
    }
    if tracker.as_mut().adjust_time
        && tracker.as_mut().total_packets == 0
        && tracker.as_mut().non_sampled_packets == 0
        && tracker.as_mut().unselected_packets == 0
    {
        tracker.as_mut().system_boot_time = raw.timestamp;
    }
    tracker.as_mut().unselected_packets += 1;
}

/// As `flow_cb()`, for a Layout: the packet is counted in its flow table.
pub fn layout_cb<T: AsMut<FlowTrackParameters>>(
    tracker: &mut T,
    layout: &mut crate::cache::run::LayoutRun,
    scratch: &mut ParsedPacket,
    raw: &RawPacket<'_>,
    want_v6: bool,
    targets: &NetflowTarget,
) {
    tracker.as_mut().last_packet_time = raw.timestamp;
    layout.set_frame(raw.linktype, raw.data, raw.orig_len);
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
