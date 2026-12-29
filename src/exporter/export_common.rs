// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

use crate::common::{Flow, FlowTrackParameters, TimeVal};
use std::net::IpAddr;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

pub const IPFIX_SOFTFLOWD_V4_TEMPLATE_ID: u16 = 1024;
pub const IPFIX_SOFTFLOWD_ICMPV4_TEMPLATE_ID: u16 = 1025;
pub const IPFIX_SOFTFLOWD_V6_TEMPLATE_ID: u16 = 2048;
pub const IPFIX_SOFTFLOWD_ICMPV6_TEMPLATE_ID: u16 = 2049;
pub const IPFIX_SOFTFLOWD_OPTION_TEMPLATE_ID: u16 = 256;
pub const IPFIX_DEFAULT_TEMPLATE_INTERVAL: i32 = 16;
/// Seconds after which templates are sent again.
pub const IPFIX_DEFAULT_TEMPLATE_TIMEOUT: u32 = 600;
/// The default of the largest L4 payload size in octets of an IPFIX, NetFlow v9 or PSAMP packet.
/// `--max-l4-payload-size` changes it at run time (`ipfix_set_max_l4_payload_size()`).
pub const IPFIX_SOFTFLOWD_MAX_L4_PAYLOAD_SIZE: usize = 1428;
/// The smallest value of `--max-l4-payload-size` (RFC 7011 section 10.3.3).  Templates that do
/// not fit in one message are sent in several.
pub const IPFIX_SOFTFLOWD_MIN_L4_PAYLOAD_SIZE: usize = 512;
/// The largest value of `--max-l4-payload-size`: the largest UDP payload over IPv4.
pub const IPFIX_SOFTFLOWD_LIMIT_L4_PAYLOAD_SIZE: usize = 65507;

pub const IPFIX_TEMPLATE_SET_ID: u16 = 2;
pub const IPFIX_OPTION_TEMPLATE_SET_ID: u16 = 3;
pub const NETFLOW9_TEMPLATE_SET_ID: u16 = 0;
pub const NETFLOW9_OPTION_TEMPLATE_SET_ID: u16 = 1;

pub const REVERSE_PEN: u32 = 29305;

pub const TMPLV4: usize = 0;
pub const TMPLICMPV4: usize = 1;
pub const TMPLV6: usize = 2;
pub const TMPLICMPV6: usize = 3;
pub const TMPLMAX: usize = 4;

static IPFIX_PKTS_UNTIL_TEMPLATE: AtomicI32 = AtomicI32::new(-1);
static NETFLOW9_SEQUENCE: AtomicU32 = AtomicU32::new(1);

pub(crate) fn netflow9_load_sequence() -> u32 {
    NETFLOW9_SEQUENCE.load(Ordering::Relaxed)
}

pub(crate) fn netflow9_store_sequence(seq: u32) {
    NETFLOW9_SEQUENCE.store(seq, Ordering::Relaxed);
}

#[cfg(feature = "softflowd_compat")]
pub(crate) fn netflow9_get_next_sequence() -> u32 {
    NETFLOW9_SEQUENCE.fetch_add(1, Ordering::Relaxed)
}
static IPFIX_TEMPLATE_INTERVAL: AtomicI32 = AtomicI32::new(IPFIX_DEFAULT_TEMPLATE_INTERVAL);
/// Seconds; 0 means that the templates are not sent again because of time.
static IPFIX_TEMPLATE_TIMEOUT: AtomicU32 = AtomicU32::new(0);
/// Template messages before the first data (`--template-initial-count`).
static IPFIX_TEMPLATE_INITIAL_COUNT: AtomicU32 = AtomicU32::new(1);
pub(crate) static IPFIX_TEMPLATE_SENT: Mutex<Option<Instant>> = Mutex::new(None);
/// Counts the requests to send the templates again (`ipfix_resend_template()`).
static IPFIX_RESEND_GENERATION: AtomicU64 = AtomicU64::new(0);
static IPFIX_MAX_L4_PAYLOAD_SIZE: AtomicUsize =
    AtomicUsize::new(IPFIX_SOFTFLOWD_MAX_L4_PAYLOAD_SIZE);

/// Sets the largest L4 payload size of an IPFIX, NetFlow v9 or PSAMP packet (`--max-l4-payload-size`).
/// Call it before the first export.
///
/// Original: `ipfix_set_max_l4_payload_size()` of `export_common.c`.
pub fn ipfix_set_max_l4_payload_size(size: usize) {
    IPFIX_MAX_L4_PAYLOAD_SIZE.store(size, Ordering::Relaxed);
}

/// Returns the largest L4 payload size of an IPFIX, NetFlow v9 or PSAMP packet.
///
/// Original: `ipfix_get_max_l4_payload_size()` of `export_common.c`.
pub fn ipfix_get_max_l4_payload_size() -> usize {
    IPFIX_MAX_L4_PAYLOAD_SIZE.load(Ordering::Relaxed)
}

/// Sets when the templates of IPFIX and NetFlow v9 are sent again: every `packets` packets
/// (16 when not given), and after `timeout` seconds when given.  They go with flow records,
/// so nothing is sent while there is none.
pub fn ipfix_set_template_refresh(packets: Option<u32>, timeout: Option<u32>) {
    if let Some(packets) = packets {
        let packets = i32::try_from(packets).unwrap_or(i32::MAX);
        IPFIX_TEMPLATE_INTERVAL.store(packets, Ordering::Relaxed);
    }
    IPFIX_TEMPLATE_TIMEOUT.store(timeout.unwrap_or(0), Ordering::Relaxed);
}

/// Whether the templates are sent again after the time even while there is no data.
static IPFIX_IDLE_TEMPLATES: AtomicBool = AtomicBool::new(false);

/// Enables `send_idle_templates()` and its siblings; for a live export over UDP.
pub fn ipfix_set_idle_templates(enabled: bool) {
    IPFIX_IDLE_TEMPLATES.store(enabled, Ordering::Relaxed);
}

/// Whether the templates are sent while there is no data.
pub fn ipfix_idle_templates() -> bool {
    IPFIX_IDLE_TEMPLATES.load(Ordering::Relaxed)
}

/// Sets how often the templates are sent before the first data; 1 when not given, which sends
/// them once, with the data.
pub fn ipfix_set_template_initial_count(count: Option<u32>) {
    IPFIX_TEMPLATE_INITIAL_COUNT.store(count.unwrap_or(1), Ordering::Relaxed);
}

/// The template messages before the first data (see `ipfix_set_template_initial_count()`).
pub fn template_initial_count() -> u32 {
    IPFIX_TEMPLATE_INITIAL_COUNT.load(Ordering::Relaxed)
}

/// Whether `timeout` seconds have passed since the templates were sent.
pub fn template_timeout_passed() -> bool {
    let timeout = IPFIX_TEMPLATE_TIMEOUT.load(Ordering::Relaxed);
    let sent = IPFIX_TEMPLATE_SENT.lock().ok().and_then(|sent| *sent);
    timeout > 0 && sent.is_some_and(|at| at.elapsed().as_secs() >= u64::from(timeout))
}

/// Records that templates were just sent, resetting the packet countdown and timestamp.
pub fn templates_were_sent() {
    set_pkts_until_template(IPFIX_TEMPLATE_INTERVAL.load(Ordering::Relaxed));
    if let Ok(mut sent) = IPFIX_TEMPLATE_SENT.lock() {
        *sent = Some(Instant::now());
    }
}

/// The packets between two sends of the templates (see `ipfix_set_template_refresh()`).
pub fn template_refresh_packets() -> i32 {
    IPFIX_TEMPLATE_INTERVAL.load(Ordering::Relaxed)
}

/// The seconds between two sends of the templates, 0 when time does not matter.
pub fn template_refresh_seconds() -> u32 {
    IPFIX_TEMPLATE_TIMEOUT.load(Ordering::Relaxed)
}

/// How many times `ipfix_resend_template()` was called, for a sender that keeps its own state.
pub fn template_resend_generation() -> u64 {
    IPFIX_RESEND_GENERATION.load(Ordering::Relaxed)
}

pub fn ipfix_resend_template() {
    IPFIX_RESEND_GENERATION.fetch_add(1, Ordering::Relaxed);
    let current = IPFIX_PKTS_UNTIL_TEMPLATE.load(Ordering::Relaxed);
    if current > 0 {
        IPFIX_PKTS_UNTIL_TEMPLATE.store(0, Ordering::Relaxed);
    }
}

pub fn pkts_until_template() -> i32 {
    IPFIX_PKTS_UNTIL_TEMPLATE.load(Ordering::Relaxed)
}

pub fn set_pkts_until_template(n: i32) {
    IPFIX_PKTS_UNTIL_TEMPLATE.store(n, Ordering::Relaxed);
}

pub fn decrement_pkts_until_template() {
    IPFIX_PKTS_UNTIL_TEMPLATE.fetch_sub(1, Ordering::Relaxed);
}

pub struct NtpTime {
    pub second: u32,
    pub fraction: u32,
}

pub fn conv_unix_to_ntp(tv: TimeVal) -> NtpTime {
    let second = (tv.tv_sec as u64 + 0x83AA7E80) as u32;
    let fraction = ((tv.tv_usec as f64 + 1.0) * (1u64 << 32) as f64 * 1.0e-6) as u32;
    NtpTime { second, fraction }
}

/// flowDirection (IPFIX IE 61, RFC 7011): 0x00 ingress, 0x01 egress.
pub const IPFIX_FLOWDIRECTION_INGRESS: u8 = 0x00;
pub const IPFIX_FLOWDIRECTION_EGRESS: u8 = 0x01;

pub fn ipfix_flow_direction(flow: &Flow, i: usize, param: &FlowTrackParameters) -> u8 {
    if param.direction_mac_set
        && param.track_level >= crate::common::TrackLevel::FullVlanEther
        && let Some(dir_mac) = param.direction_mac
    {
        if flow.key.ethermac[i] == dir_mac {
            return IPFIX_FLOWDIRECTION_EGRESS;
        }
        if flow.key.ethermac[i ^ 1] == dir_mac {
            return IPFIX_FLOWDIRECTION_INGRESS;
        }
    }
    i as u8
}

pub fn ipfix_flow_to_template_index(flow: &Flow) -> usize {
    if flow.key.af == libc::AF_INET as u16 {
        if flow.key.protocol == libc::IPPROTO_ICMP as u8 {
            TMPLICMPV4
        } else {
            TMPLV4
        }
    } else if flow.key.af == libc::AF_INET6 as u16 {
        if flow.key.protocol == libc::IPPROTO_ICMPV6 as u8 {
            TMPLICMPV6
        } else {
            TMPLV6
        }
    } else {
        TMPLV4
    }
}

pub fn valuate_icmp(flow: &Flow) -> bool {
    (flow.key.af == libc::AF_INET as u16 && flow.key.protocol == libc::IPPROTO_ICMP as u8)
        || (flow.key.af == libc::AF_INET6 as u16 && flow.key.protocol == libc::IPPROTO_ICMPV6 as u8)
}

pub fn export_build_flow_header(
    packet: &mut Vec<u8>,
    version: u16,
    param: &FlowTrackParameters,
) -> usize {
    let now = crate::exporter::active_now(param);
    let sys_uptime = now.sub_ms(&param.system_boot_time);

    match version {
        1 | 5 => {
            packet.extend_from_slice(&version.to_be_bytes());
            packet.extend_from_slice(&0u16.to_be_bytes()); // placeholder for flows count
            packet.extend_from_slice(&sys_uptime.to_be_bytes());
            packet.extend_from_slice(&(now.tv_sec as u32).to_be_bytes());
            packet.extend_from_slice(&((now.tv_usec * 1000) as u32).to_be_bytes());
            if version == 5 {
                packet.extend_from_slice(&(param.flows_exported as u32).to_be_bytes());
                packet.push(0); // engine_type
                packet.push(0); // engine_id
                let sampling = if param.sample_rate > 0 {
                    0x4000 | (param.sample_rate & 0x3FFF) as u16
                } else {
                    0
                };
                packet.extend_from_slice(&sampling.to_be_bytes());
            }
            packet.len()
        }
        9 => {
            packet.extend_from_slice(&9u16.to_be_bytes());
            packet.extend_from_slice(&0u16.to_be_bytes()); // placeholder for flows count
            packet.extend_from_slice(&sys_uptime.to_be_bytes());
            packet.extend_from_slice(&(now.tv_sec as u32).to_be_bytes());
            packet.extend_from_slice(
                &((param.flows_exported + param.records_sent) as u32).to_be_bytes(),
            );
            packet.extend_from_slice(&param.observation_domain_id.to_be_bytes());
            packet.len()
        }
        _ => {
            // IPFIX (10)
            packet.extend_from_slice(&10u16.to_be_bytes());
            packet.extend_from_slice(&0u16.to_be_bytes()); // placeholder for length
            packet.extend_from_slice(&(now.tv_sec as u32).to_be_bytes());
            packet.extend_from_slice(
                &((param.flows_exported + param.records_sent) as u32).to_be_bytes(),
            );
            packet.extend_from_slice(&param.observation_domain_id.to_be_bytes());
            packet.len()
        }
    }
}

/// Length of the interfaceName field (IE 82) of the option records.
pub const INTERFACE_NAME_FIELD_LEN: usize = 16;

/// Encode the interface name of the option records: the capture interface,
/// or the file name with `-r`, cut at 15 bytes and padded with zeros.  Like
/// the C version, the field always ends with a NUL, and a character of several
/// bytes is not cut in the middle (RFC 7011 section 6.1.6).
///
/// Original: export.c (`enc_interfaceName()`)
pub fn interface_name_field(name: &str) -> [u8; INTERFACE_NAME_FIELD_LEN] {
    let mut field = [0u8; INTERFACE_NAME_FIELD_LEN];
    let bytes = name.as_bytes();
    let mut n = bytes.len().min(INTERFACE_NAME_FIELD_LEN - 1);
    while !name.is_char_boundary(n) {
        n -= 1;
    }
    field[..n].copy_from_slice(&bytes[..n]);
    field
}

#[cfg(feature = "softflowd_compat")]
pub use crate::compat::export_ipfix::{
    send_idle_templates, send_ipfix, send_ipfix_bi, send_ipfix_flows, send_netflow_v9,
};

/// Writes the address of `-e` for a field of `length` octets (4: IPv4, 16: IPv6): the first address
/// of the list with that family, as the loop of `enc_exporterAddress()` in C.  The field is zero
/// when there is none.
///
/// Original: export.c (`enc_exporterAddress()`, `enc_originalExporterAddress()`)
pub(crate) fn write_exporter_address(addrs: &[SocketAddr], dst: &mut [u8], length: usize) {
    dst[..length].fill(0);
    for addr in addrs {
        match addr.ip() {
            IpAddr::V4(v4) if length == 4 => return dst[..4].copy_from_slice(&v4.octets()),
            IpAddr::V6(v6) if length == 16 => return dst[..16].copy_from_slice(&v6.octets()),
            _ => {}
        }
    }
}

#[cfg(test)]
mod interface_name_tests {
    use super::*;

    #[test]
    fn short_name_is_zero_padded() {
        let f = interface_name_field("eth0");
        assert_eq!(&f[..4], b"eth0");
        assert!(f[4..].iter().all(|&b| b == 0));
    }

    #[test]
    fn long_name_is_cut_at_15_bytes_and_ends_with_nul() {
        let f = interface_name_field("/tmp/a-long-file-name.pcap");
        assert_eq!(&f, b"/tmp/a-long-fil\0");
    }

    #[test]
    fn a_character_of_several_bytes_is_not_cut() {
        // 13 bytes of ASCII, then a character of 3 bytes that does not fit.
        let f = interface_name_field("0123456789abc\u{3042}.pcap");
        assert_eq!(&f, b"0123456789abc\0\0\0");
    }

    #[test]
    fn name_of_exactly_15_bytes_is_kept() {
        assert_eq!(
            &interface_name_field("0123456789abcde"),
            b"0123456789abcde\0"
        );
    }
}
