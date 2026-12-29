// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2002 Damien Miller <djm@mindrot.org>
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

use crate::common::{FlowTrackParameters, TimeVal};
#[cfg(feature = "softflowd_compat")]
pub use crate::compat::send::{SendParameter, send_flows};
use std::net::{TcpStream, UdpSocket};
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(feature = "softflowd_compat")]
pub use crate::compat::export;
pub mod export_common;
#[cfg(feature = "softflowd_compat")]
pub use crate::compat::export_fixed;
pub mod export_worker;
pub mod fixed;
#[cfg(feature = "ntopng")]
pub mod ntopng;
pub mod psamp;
pub mod record;

pub use fixed::FixedEncoder;
pub use record::FlowRecord;

pub use export_common::ipfix_resend_template as resend_template;
#[cfg(feature = "softflowd_compat")]
pub use export_common::{send_ipfix, send_ipfix_bi, send_netflow_v9};
#[cfg(feature = "softflowd_compat")]
pub use export_fixed::{send_netflow_v1, send_netflow_v5};
#[cfg(all(feature = "ntopng", feature = "softflowd_compat"))]
pub use ntopng::send_ntopng;

pub enum ExportSocket {
    Udp(UdpSocket),
    Tcp(TcpStream),
    #[cfg(feature = "ntopng")]
    Zmq {
        context: zmq::Context,
        socket: zmq::Socket,
    },
}

impl ExportSocket {
    pub fn send(&self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            ExportSocket::Udp(s) => s.send(buf),
            ExportSocket::Tcp(s) => {
                use std::io::Write;
                let mut s_ref = s;
                s_ref.write_all(buf)?;
                Ok(buf.len())
            }
            #[cfg(feature = "ntopng")]
            ExportSocket::Zmq { .. } => Err(std::io::Error::other(
                "Zmq socket does not support standard send",
            )),
        }
    }
}

impl AsRawFd for ExportSocket {
    fn as_raw_fd(&self) -> RawFd {
        match self {
            ExportSocket::Udp(s) => s.as_raw_fd(),
            ExportSocket::Tcp(s) => s.as_raw_fd(),
            #[cfg(feature = "ntopng")]
            ExportSocket::Zmq { socket, .. } => socket.as_raw_fd(),
        }
    }
}

pub struct Destination {
    pub socket: ExportSocket,
    pub arg: String,
}

pub struct NetflowTarget {
    pub destinations: Vec<Destination>,
    pub version: u32,
    pub is_loadbalance: bool,
}

/// The number of export packets sent so far, as the `static` counter of
/// `send_multi_destinations()` in `sender.c`: with `-l` it chooses the destination of the next
/// packet, so it is one counter for the whole program, not one for each call.
static PACKETS_SENT: AtomicU64 = AtomicU64::new(0);

impl NetflowTarget {
    /// Sends the packet to every destination, or with `-l` to the next one in turn.
    ///
    /// Original: `send_multi_destinations()` in `sender.c`.  Returns the number of destinations
    /// that did not get the packet; with -l their failure is an error.
    pub fn send_multi_destinations(&self, packet: &[u8]) -> std::io::Result<usize> {
        self.send_packet(packet, self.is_loadbalance)
    }

    /// Sends the packet to every destination also with `-l`: the template packet that C sends
    /// alone (`export_common.c`, `send_multi_destinations()` with `is_loadbalance` 0).
    pub fn send_to_every_destination(&self, packet: &[u8]) -> std::io::Result<usize> {
        self.send_packet(packet, false)
    }

    /// Sends an IPFIX message with the Sequence Number of each destination (RFC 7011 section
    /// 3.1) to every destination, or with `loadbalance` to the next one in turn.
    /// `destination_records` has the Data Records sent to each destination so far.
    ///
    /// Original: `send_ipfix_destinations()` in `sender.c`.
    pub fn send_ipfix(
        &self,
        packet: &mut [u8],
        data_records: u64,
        loadbalance: bool,
        destination_records: &mut Vec<u64>,
    ) -> std::io::Result<usize> {
        if self.destinations.is_empty() {
            return Ok(0);
        }
        destination_records.resize(self.destinations.len(), 0);
        let sent = PACKETS_SENT.load(Ordering::Relaxed);
        let next = (sent % self.destinations.len() as u64) as usize;
        let mut failed = 0;
        for (i, dest) in self.destinations.iter().enumerate() {
            if loadbalance && i != next {
                continue;
            }
            let sequence = (destination_records[i] & 0xffff_ffff) as u32;
            packet[8..12].copy_from_slice(&sequence.to_be_bytes());
            destination_records[i] += data_records;
            let result = dest.socket.send(packet);
            // As send_packet(): the failure of the one destination of -l is an error, and the
            // failures of the others are counted.
            if loadbalance {
                result?;
            } else if result.is_err() {
                failed += 1;
            }
        }
        PACKETS_SENT.fetch_add(1, Ordering::Relaxed);
        Ok(failed)
    }

    fn send_packet(&self, packet: &[u8], loadbalance: bool) -> std::io::Result<usize> {
        if self.destinations.is_empty() {
            return Ok(0);
        }

        let mut failed = 0;
        if loadbalance {
            let sent = PACKETS_SENT.load(Ordering::Relaxed);
            let idx = (sent % self.destinations.len() as u64) as usize;
            self.destinations[idx].socket.send(packet)?;
        } else {
            for dest in &self.destinations {
                // Clear errors on the socket if any, similar to getsockopt(SO_ERROR)
                if dest.socket.send(packet).is_err() {
                    failed += 1;
                }
            }
        }
        PACKETS_SENT.fetch_add(1, Ordering::Relaxed);
        Ok(failed)
    }
}

pub fn active_now(param: &FlowTrackParameters) -> TimeVal {
    if param.adjust_time {
        param.last_packet_time
    } else {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        TimeVal {
            tv_sec: now.as_secs() as i64,
            tv_usec: now.subsec_micros() as i32,
        }
    }
}
