// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! `exportMode` `fallback` of an Exporting Process (RFC 6728 section 4.4).
//!
//! TCP and SCTP: one destination is used at a time.  When sending to it fails the next one is
//! used, and there is no return.
//!
//! UDP differs from RFC 6728, which has each record sent to one destination only: a destination
//! that fails is still sent to, and the next one is added.  When the failed one is sent to
//! without an error twice in a row, the added ones are left out again.  Errors are those of
//! `send()` and the ICMP errors of the error queue of the socket (`IP_RECVERR`), so that a
//! Collector that drops the datagrams in silence is not noticed (RFC 7011 section 10.3.5).
//!
//! A destination that starts to be used, or works again, gets the Templates first, and has its own IPFIX
//! Sequence Numbers.

use crate::exporter::ExportSocket;
use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

/// The messages of a destination whose time of sending is kept, to measure the round trip.
const SENT_KEPT: usize = 64;

/// The octets that tell a message from another one: the header with its time and Sequence
/// Number.
const PREFIX: usize = 20;

/// An ICMP error of a datagram.
struct IcmpError {
    /// The start of the datagram that the error is about.
    datagram: Vec<u8>,
    /// When it arrived.
    arrived: SystemTime,
}

/// Whether a UDP destination works, without a fixed timer.
///
/// A message is a success when no error has arrived a window after it was sent.  The window
/// is the round trip, or the time between errors when that is longer: a host limits the rate of
/// its ICMP errors (Linux: one a second).  The smaller of the last two times between errors is
/// taken, so that the time between two outages does not count.
#[derive(Default)]
struct Health {
    down: bool,
    round_trip: Duration,
    last_error: Option<Instant>,
    gaps: [Option<Duration>; 2],
    probe: Option<Instant>,
    successes: u32,
}

impl Health {
    fn error(&mut self, at: Instant, round_trip: Duration) {
        if let Some(last) = self.last_error {
            self.gaps = [self.gaps[1], Some(at.saturating_duration_since(last))];
        }
        self.last_error = Some(at);
        self.round_trip = round_trip;
        self.down = true;
        self.successes = 0;
        self.probe = None;
    }

    fn window(&self) -> Duration {
        let between_errors = match self.gaps {
            [Some(a), Some(b)] => a.min(b),
            _ => Duration::ZERO,
        };
        self.round_trip.max(between_errors)
    }

    /// A message is sent at `now`.
    fn sending(&mut self, now: Instant) {
        if !self.down {
            return;
        }
        match self.probe {
            Some(probe) if now.saturating_duration_since(probe) >= self.window() => {
                self.successes += 1;
                self.probe = Some(now);
                if self.successes >= 2 {
                    self.down = false;
                    self.probe = None;
                }
            }
            Some(_) => {}
            None => self.probe = Some(now),
        }
    }
}

struct Member {
    socket: ExportSocket,
    name: String,
    health: Health,
    /// Whether the message before this one was sent to it.
    active: bool,
    /// The IPFIX Sequence Number of the group minus that of this destination.
    offset: u32,
    /// The Sequence Number of the destination when it was last left out.
    next: u32,
    sent: VecDeque<([u8; PREFIX], SystemTime)>,
    /// A stream that has failed is not used again.
    broken: bool,
}

impl Member {
    fn read_errors(&mut self) {
        for error in icmp_errors(&self.socket) {
            let sent = self
                .sent
                .iter()
                .rev()
                .find(|(prefix, _)| error.datagram.starts_with(prefix))
                .or(self.sent.back());
            let round_trip = sent
                .and_then(|(_, at)| error.arrived.duration_since(*at).ok())
                .unwrap_or_default();
            let age = error.arrived.elapsed().unwrap_or_default();
            let now = Instant::now();
            self.failed(now.checked_sub(age).unwrap_or(now), round_trip);
        }
    }

    fn failed(&mut self, at: Instant, round_trip: Duration) {
        if !self.health.down {
            log::warn!("fallback: sending to {} failed", self.name);
        }
        self.health.error(at, round_trip);
    }

    /// Sends the message with the Sequence Number of this destination.
    fn send(&mut self, message: &[u8]) -> std::io::Result<()> {
        let mut message = message.to_vec();
        if message.starts_with(&[0, 10]) && message.len() >= 16 {
            let group = u32::from_be_bytes([message[8], message[9], message[10], message[11]]);
            message[8..12].copy_from_slice(&group.wrapping_sub(self.offset).to_be_bytes());
        }
        let mut prefix = [0u8; PREFIX];
        let length = message.len().min(PREFIX);
        prefix[..length].copy_from_slice(&message[..length]);
        if self.sent.len() == SENT_KEPT {
            self.sent.pop_front();
        }
        self.sent.push_back((prefix, SystemTime::now()));
        self.socket.send(&message).map(|_| ())
    }

    /// Starts to use the destination with the message of `sequence`: the Templates go first.
    fn activate(&mut self, sequence: u32, templates: &[Vec<u8>]) -> std::io::Result<()> {
        self.offset = sequence.wrapping_sub(self.next);
        self.active = true;
        templates.iter().try_for_each(|t| self.send(t))
    }

    fn leave_out(&mut self, sequence: u32) {
        if self.active {
            self.next = sequence.wrapping_sub(self.offset);
            self.active = false;
        }
    }
}

struct Group {
    members: Vec<Member>,
    /// The Template Sets sent so far, by Set ID and first Template ID.
    templates: BTreeMap<(u16, u16), Vec<u8>>,
    /// The destination in use for a stream.
    current: usize,
}

/// The destinations of an Exporting Process with `fallback`, used as one socket.
pub struct Failover {
    group: Mutex<Group>,
    datagrams: bool,
}

fn half(message: &[u8], at: usize) -> Option<u16> {
    message
        .get(at..at + 2)
        .map(|b| u16::from_be_bytes([b[0], b[1]]))
}

/// The length of the header and the Set IDs of Templates of NetFlow v9 and IPFIX.
fn format_of(message: &[u8]) -> Option<(usize, [u16; 2])> {
    match half(message, 0) {
        Some(10) => Some((16, [2, 3])),
        Some(9) => Some((20, [0, 1])),
        _ => None,
    }
}

/// Keeps the Template Sets of `message`.
fn keep_templates(templates: &mut BTreeMap<(u16, u16), Vec<u8>>, message: &[u8]) {
    let Some((mut at, ids)) = format_of(message) else {
        return;
    };
    while let (Some(id), Some(length)) = (half(message, at), half(message, at + 2)) {
        let Some(set) = message.get(at..at + usize::from(length).max(4)) else {
            break;
        };
        if ids.contains(&id)
            && let Some(first) = half(set, 4)
        {
            templates.insert((id, first), set.to_vec());
        }
        at += set.len();
    }
}

/// The number of Template Records of a NetFlow v9 Template or Options Template FlowSet.
fn v9_records(set: &[u8]) -> u16 {
    let options = half(set, 0) == Some(1);
    let mut at = 4;
    let mut records = 0;
    while let (Some(_), Some(a)) = (half(set, at), half(set, at + 2)) {
        let length = if options {
            // Option Scope Length and Option Length, in octets.
            match half(set, at + 4) {
                Some(b) => 6 + usize::from(a) + usize::from(b),
                None => break,
            }
        } else {
            4 + 4 * usize::from(a)
        };
        if at + length > set.len() {
            break;
        }
        at += length;
        records += 1;
    }
    records
}

/// One message for each Template Set, with the header of `message`.
fn template_messages(templates: &BTreeMap<(u16, u16), Vec<u8>>, message: &[u8]) -> Vec<Vec<u8>> {
    let Some((header, _)) = format_of(message) else {
        return Vec::new();
    };
    let Some(header) = message.get(..header) else {
        return Vec::new();
    };
    templates
        .values()
        .map(|set| {
            let mut out = header.to_vec();
            out.extend_from_slice(set);
            if header.len() == 16 {
                let length = out.len() as u16;
                out[2..4].copy_from_slice(&length.to_be_bytes());
            } else {
                out[2..4].copy_from_slice(&v9_records(set).to_be_bytes());
            }
            out
        })
        .collect()
}

impl Failover {
    /// `destinations` are the sockets and their names, the primary one first; all of UDP or
    /// all of a stream transport.
    pub fn new(destinations: Vec<(ExportSocket, String)>) -> Self {
        let datagrams = matches!(destinations.first(), Some((ExportSocket::Udp(_), _)));
        let members = destinations
            .into_iter()
            .enumerate()
            .map(|(index, (socket, name))| {
                receive_errors(&socket);
                Member {
                    socket,
                    name,
                    health: Health::default(),
                    active: index == 0,
                    offset: 0,
                    next: 0,
                    sent: VecDeque::new(),
                    broken: false,
                }
            })
            .collect();
        Failover {
            group: Mutex::new(Group {
                members,
                templates: BTreeMap::new(),
                current: 0,
            }),
            datagrams,
        }
    }

    /// Sends to the destinations in use; an error when none of them took the message.
    pub fn send(&self, message: &[u8]) -> std::io::Result<usize> {
        let group = &mut *self.group.lock().unwrap();
        keep_templates(&mut group.templates, message);
        let sequence = message
            .get(8..12)
            .map_or(0, |b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
        let delivered = if self.datagrams {
            send_datagram(group, message, sequence)
        } else {
            send_stream(group, message, sequence)
        };
        if delivered {
            Ok(message.len())
        } else {
            Err(std::io::Error::other("no destination of fallback works"))
        }
    }
}

/// To the destinations in their order, up to the first one that works.
fn send_datagram(group: &mut Group, message: &[u8], sequence: u32) -> bool {
    let templates = template_messages(&group.templates, message);
    let mut delivered = false;
    let mut needed = true;
    for member in &mut group.members {
        if !needed {
            member.leave_out(sequence);
            continue;
        }
        member.read_errors();
        let was_down = member.health.down;
        member.health.sending(Instant::now());
        if was_down && !member.health.down {
            log::info!("fallback: {} works again", member.name);
            // A Collector that has been started again has lost them.
            if templates.iter().any(|t| member.send(t).is_err()) {
                member.read_errors();
            }
        }
        if !member.active && member.activate(sequence, &templates).is_err() {
            member.failed(Instant::now(), Duration::ZERO);
        }
        let mut result = member.send(message);
        if result.is_err() {
            // The error of an earlier datagram: this one has not been sent.
            member.read_errors();
            result = member.send(message);
        }
        match result {
            Ok(()) => delivered = true,
            Err(_) => member.failed(Instant::now(), Duration::ZERO),
        }
        needed = member.health.down;
    }
    delivered
}

/// To the destination in use, or to the next one when that fails.
fn send_stream(group: &mut Group, message: &[u8], sequence: u32) -> bool {
    let templates = template_messages(&group.templates, message);
    while let Some(member) = group.members.get_mut(group.current) {
        if !member.broken {
            let result = if member.active {
                member.send(message)
            } else {
                member
                    .activate(sequence, &templates)
                    .and_then(|()| member.send(message))
            };
            match result {
                Ok(()) => return true,
                Err(e) => {
                    log::warn!("fallback: sending to {} failed: {e}", member.name);
                    member.broken = true;
                }
            }
        }
        if group.current + 1 == group.members.len() {
            break;
        }
        group.current += 1;
    }
    false
}

/// Asks for the ICMP errors of a UDP socket with the time of their arrival.
#[cfg(target_os = "linux")]
fn receive_errors(socket: &ExportSocket) {
    use nix::sys::socket::{setsockopt, sockopt};
    let ExportSocket::Udp(socket) = socket else {
        return;
    };
    let ipv6 = socket.peer_addr().is_ok_and(|addr| addr.is_ipv6());
    let errors = if ipv6 {
        setsockopt(socket, sockopt::Ipv6RecvErr, &true)
    } else {
        setsockopt(socket, sockopt::Ipv4RecvErr, &true)
    };
    if let Err(e) = errors.and_then(|()| setsockopt(socket, sockopt::ReceiveTimestamp, &true)) {
        log::warn!("fallback: the ICMP errors cannot be received: {e}");
    }
}

/// The ICMP errors that wait in the error queue of a UDP socket.
#[cfg(target_os = "linux")]
fn icmp_errors(socket: &ExportSocket) -> Vec<IcmpError> {
    use nix::sys::socket::{ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg};
    use std::io::IoSliceMut;
    use std::os::fd::AsRawFd;
    let ExportSocket::Udp(socket) = socket else {
        return Vec::new();
    };
    // ee_origin of sock_extended_err: SO_EE_ORIGIN_ICMP and SO_EE_ORIGIN_ICMP6.
    let from_icmp =
        |origin: u8, errno: u32| matches!(origin, 2 | 3) && errno != libc::EMSGSIZE as u32;
    let mut errors = Vec::new();
    loop {
        let mut data = [0u8; PREFIX];
        let mut control = vec![0u8; 512];
        let mut iov = [IoSliceMut::new(&mut data)];
        let Ok(message) = recvmsg::<SockaddrStorage>(
            socket.as_raw_fd(),
            &mut iov,
            Some(&mut control),
            MsgFlags::MSG_ERRQUEUE | MsgFlags::MSG_DONTWAIT,
        ) else {
            return errors;
        };
        let length = message.bytes.min(PREFIX);
        // A too large datagram says nothing about the Collector.
        let mut icmp = false;
        let mut arrived = SystemTime::now();
        for part in message.cmsgs().into_iter().flatten() {
            match part {
                ControlMessageOwned::Ipv4RecvErr(error, _) => {
                    icmp = from_icmp(error.ee_origin, error.ee_errno);
                }
                ControlMessageOwned::Ipv6RecvErr(error, _) => {
                    icmp = from_icmp(error.ee_origin, error.ee_errno);
                }
                ControlMessageOwned::ScmTimestamp(time) => {
                    arrived = SystemTime::UNIX_EPOCH
                        + Duration::new(time.tv_sec() as u64, time.tv_usec() as u32 * 1000);
                }
                _ => {}
            }
        }
        if icmp {
            errors.push(IcmpError {
                datagram: data[..length].to_vec(),
                arrived,
            });
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn receive_errors(_socket: &ExportSocket) {}

#[cfg(not(target_os = "linux"))]
fn icmp_errors(_socket: &ExportSocket) -> Vec<IcmpError> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::{TcpListener, TcpStream, UdpSocket};

    /// An IPFIX message with a Template Set, or with a Data Set of one record.
    fn message(set: u16, sequence: u32) -> Vec<u8> {
        let mut out = vec![0, 10, 0, 24, 0, 0, 0, 1];
        out.extend_from_slice(&sequence.to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 1]);
        out.extend_from_slice(&set.to_be_bytes());
        out.extend_from_slice(&[0, 8, 1, 0, 0, 0]);
        out
    }

    fn udp_to(receiver: &UdpSocket) -> ExportSocket {
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.connect(receiver.local_addr().unwrap()).unwrap();
        ExportSocket::Udp(sender)
    }

    /// The Set ID and Sequence Number of each datagram that has arrived.
    fn received(socket: &UdpSocket) -> Vec<(u16, u32)> {
        socket
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let mut buf = [0u8; 100];
        std::iter::from_fn(|| socket.recv(&mut buf).ok().map(|_| buf))
            .map(|m| {
                let sequence = u32::from_be_bytes([m[8], m[9], m[10], m[11]]);
                (u16::from_be_bytes([m[16], m[17]]), sequence)
            })
            .collect()
    }

    #[test]
    fn two_successes_a_window_apart_make_a_destination_work_again() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut health = Health::default();
        health.error(at(0), Duration::from_millis(50));
        for ms in [1, 20, 40] {
            health.sending(at(ms));
        }
        // 40 ms is within the round trip.
        assert_eq!((health.down, health.successes), (true, 0));
        health.sending(at(60));
        assert_eq!((health.down, health.successes), (true, 1));
        health.sending(at(120));
        assert!(!health.down);
        // Errors a second apart, as a host with a rate limit sends them, lengthen the
        // window; the time between two outages does not.
        for ms in [1_000, 2_000, 3_000] {
            health.error(at(ms), Duration::from_millis(1));
        }
        assert_eq!(health.window(), Duration::from_secs(1));
        health.error(at(3_600_000), Duration::from_millis(1));
        assert_eq!(health.window(), Duration::from_secs(1));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn udp_adds_the_next_destination_with_the_templates_first() {
        let secondary = UdpSocket::bind("127.0.0.1:0").unwrap();
        // Nothing listens at the primary one.
        let closed = UdpSocket::bind("127.0.0.1:0").unwrap();
        let primary = udp_to(&closed);
        drop(closed);
        let failover = Failover::new(vec![
            (primary, "primary".into()),
            (udp_to(&secondary), "secondary".into()),
        ]);
        failover.send(&message(2, 0)).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        // The ICMP error of the first datagram is read now.
        failover.send(&message(256, 5)).unwrap();
        // Template first, then the data, numbered from 0 for this destination.
        assert_eq!(received(&secondary), [(2, 0), (256, 0)]);
    }

    #[test]
    fn a_stream_switches_to_the_next_destination_and_stays() {
        let listeners = [(); 2].map(|()| TcpListener::bind("127.0.0.1:0").unwrap());
        let connect = |l: &TcpListener| {
            ExportSocket::Tcp(TcpStream::connect(l.local_addr().unwrap()).unwrap())
        };
        let failover = Failover::new(vec![
            (connect(&listeners[0]), "primary".into()),
            (connect(&listeners[1]), "secondary".into()),
        ]);
        let (mut secondary, _) = listeners[1].accept().unwrap();
        failover.send(&message(2, 0)).unwrap();
        // The primary one closes: a later write fails.
        drop(listeners[0].accept().unwrap());
        for sequence in 1..20 {
            failover.send(&message(256, sequence)).unwrap();
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut first = [0u8; 48];
        secondary.read_exact(&mut first).unwrap();
        // The Template, then the data, with the Sequence Numbers of the new session.
        assert_eq!(u16::from_be_bytes([first[16], first[17]]), 2);
        assert_eq!(u16::from_be_bytes([first[40], first[41]]), 256);
        assert_eq!(first[32..36], [0, 0, 0, 0]);
    }
}
