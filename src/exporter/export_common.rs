// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

use crate::common::{Flow, FlowTrackParameters, TimeVal};
use crate::exporter::NetflowTarget;
use crate::exporter::SendParameter;
use crate::exporter::export::{ExportCtx, emit_group};
use crate::exporter::export_template::{build_templates, put_templates};
use crate::exporter::send_flows;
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

pub(crate) fn netflow9_get_next_sequence() -> u32 {
    NETFLOW9_SEQUENCE.fetch_add(1, Ordering::Relaxed)
}
static IPFIX_TEMPLATE_INTERVAL: AtomicI32 = AtomicI32::new(IPFIX_DEFAULT_TEMPLATE_INTERVAL);
/// Seconds; 0 means that the templates are not sent again because of time.
static IPFIX_TEMPLATE_TIMEOUT: AtomicU32 = AtomicU32::new(0);
/// Template messages before the first data (`--template-initial-count`).
static IPFIX_TEMPLATE_INITIAL_COUNT: AtomicU32 = AtomicU32::new(1);
static IPFIX_TEMPLATE_SENT: Mutex<Option<Instant>> = Mutex::new(None);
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

pub fn get_pkts_until_template() -> i32 {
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
    let now = crate::exporter::get_active_now(param);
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

/// Sends a message that holds only Template and Options Sets to every destination.
fn send_template_packet(
    sp: &mut SendParameter,
    packet: &mut [u8],
    version: u16,
    records: u16,
    data_records: u64,
) {
    if version == 10 {
        let total_len = packet.len() as u16;
        packet[2..4].copy_from_slice(&total_len.to_be_bytes());
    } else {
        packet[2..4].copy_from_slice(&records.to_be_bytes());
        let seq = netflow9_get_next_sequence();
        packet[12..16].copy_from_slice(&seq.to_be_bytes());
    }
    log::debug!("Sending flow packet len = {}", packet.len());
    if version == 10 {
        let _ = sp.target.send_ipfix(
            packet,
            data_records,
            false,
            &mut sp.param.ipfix_destination_records,
        );
    } else {
        let _ = sp.target.send_to_every_destination(packet);
    }
}

/// Original: `send_ipfix_flows()` in `export_common.c`; the loop that writes a flow is
/// `ipfix_flow_to_flowset()` of `export_template.c`.
pub fn send_ipfix_flows(sp: &mut SendParameter, bi_flag: bool, version: u16) -> i32 {
    let tmpls = build_templates(sp.param, bi_flag, version);
    let num_flows = sp.flows.len();
    if version != 9 && version != 10 {
        return -1;
    }

    if get_pkts_until_template() <= 0 {
        set_pkts_until_template(0);
    }

    let max_l4_payload_size = ipfix_get_max_l4_payload_size();
    // Room in a message; a multiple of 4 so that Set padding always fits.
    let capacity = max_l4_payload_size & !3;
    let mut num_packets = 0;
    let mut j = 0;
    // The records of a flow are built here and copied into the packet; the buffer is
    // used again for the next flow, not allocated for each flow.
    let mut flow_bytes: Vec<u8> = Vec::with_capacity(256);

    // Set when the templates left no room for a record: send it first.
    let mut skip_template = false;
    // Without flows only the templates are sent (`send_idle_templates()`).
    while j < num_flows || num_flows == 0 {
        let mut packet = Vec::with_capacity(max_l4_payload_size);
        let _ = export_build_flow_header(&mut packet, version, sp.param);

        // The records of this message other than flow records: all of them, and the Options
        // Data Records among them, which are Data Records of IPFIX too.
        let mut template_records = 0u16;
        let mut option_data_records = 0u64;

        let with_template = !std::mem::take(&mut skip_template)
            && (get_pkts_until_template() <= 0 || template_timeout_passed());
        if with_template {
            // The templates may not fit in one message: build them aside, then copy them Set
            // by Set, sending a message whenever the next Set does not fit (RFC 7011 section
            // 10.3.3).  Each of these Sets holds one record.
            let mut sets = Vec::new();
            put_templates(&mut sets, &tmpls, bi_flag, version, sp);
            // RFC 7011 section 8.4: before the first data, the templates can be sent several
            // times in messages of their own.
            let never_sent = IPFIX_TEMPLATE_SENT.lock().is_ok_and(|sent| sent.is_none());
            let copies = if never_sent {
                template_initial_count()
            } else {
                1
            };
            templates_were_sent();

            for _ in 0..copies {
                let mut pos = 0;
                while pos < sets.len() {
                    let set_id = u16::from_be_bytes([sets[pos], sets[pos + 1]]);
                    let set_len = usize::from(u16::from_be_bytes([sets[pos + 2], sets[pos + 3]]));
                    if template_records > 0 && packet.len() + set_len > capacity {
                        send_template_packet(
                            sp,
                            &mut packet,
                            version,
                            template_records,
                            option_data_records,
                        );
                        num_packets += 1;
                        template_records = 0;
                        option_data_records = 0;
                        packet.clear();
                        let _ = export_build_flow_header(&mut packet, version, sp.param);
                    }
                    packet.extend_from_slice(&sets[pos..pos + set_len]);
                    template_records += 1;
                    // A Set ID from 256 is a Data Set: the Options Data Record.
                    if set_id >= IPFIX_SOFTFLOWD_OPTION_TEMPLATE_ID {
                        option_data_records += 1;
                    }
                    pos += set_len;
                }

                if copies > 1 || (sp.target.is_loadbalance && sp.target.destinations.len() > 1) {
                    // Template-only message.
                    send_template_packet(
                        sp,
                        &mut packet,
                        version,
                        template_records,
                        option_data_records,
                    );
                    if copies > 1 {
                        num_packets += 1;
                    }
                    template_records = 0;
                    option_data_records = 0;
                    packet.clear();
                    let _ = export_build_flow_header(&mut packet, version, sp.param);
                }
            }
        }

        if num_flows == 0 {
            if template_records > 0 {
                send_template_packet(
                    sp,
                    &mut packet,
                    version,
                    template_records,
                    option_data_records,
                );
                num_packets += 1;
            }
            break;
        }

        let mut dh_offset: Option<usize> = None;
        let mut last_af = 0u16;
        let mut last_icmp_flag = -1i8;
        let mut records = 0usize;
        let mut last_valid = 0usize;
        let mut i = 0usize;

        while i + j < num_flows {
            let flow = sp.flows[i + j];
            let af = flow.key.af;
            let icmp_flag = if valuate_icmp(flow) { 1 } else { 0 };

            if dh_offset.is_none() || af != last_af || icmp_flag != last_icmp_flag {
                if let Some(dh_off) = dh_offset {
                    let pad = (4 - (packet.len() % 4)) % 4;
                    if pad > 0 {
                        packet.resize(packet.len() + pad, 0);
                    }
                    let set_len = (packet.len() - dh_off) as u16;
                    packet[dh_off + 2..dh_off + 4].copy_from_slice(&set_len.to_be_bytes());
                }

                if packet.len() + 4 > capacity {
                    dh_offset = None;
                    break;
                }

                last_valid = packet.len();
                let tmplindex = ipfix_flow_to_template_index(flow);
                let tmpl = &tmpls[tmplindex];
                let set_id = tmpl.template_id;
                dh_offset = Some(packet.len());
                packet.extend_from_slice(&set_id.to_be_bytes());
                packet.extend_from_slice(&0u16.to_be_bytes()); // placeholder
                last_af = af;
                last_icmp_flag = icmp_flag;
            }

            let tmplindex = ipfix_flow_to_template_index(flow);
            let tmpl = &tmpls[tmplindex];
            // A flow of ICMP is never a Biflow, see build_templates().
            let flow_bi = bi_flag && icmp_flag == 0;
            let frecnum = if flow_bi { 1 } else { 2 };
            let mut flow_written = 0;
            flow_bytes.clear();

            for dir in 0..frecnum {
                if !flow_bi && flow.octets[dir] == 0 {
                    continue;
                }
                let ctx = ExportCtx { sp, flow, i: dir };
                let old_len = flow_bytes.len();
                flow_bytes.resize(old_len + tmpl.data_len, 0);
                let mut off = emit_group(&tmpl.fields, &mut flow_bytes, old_len, &ctx);
                if flow_bi && dir == 0 {
                    let bictx = ExportCtx { sp, flow, i: 1 };
                    off = emit_group(&tmpl.bi_fields, &mut flow_bytes, off, &bictx);
                }
                for k in 0..sp.param.max_num_label as usize {
                    // The first 3 octets of the label stack entry on the wire (Label, Exp and
                    // S, without the TTL), as the C version copies them.
                    let lbl_bytes = flow.key.mpls_labels[k].to_be_bytes();
                    flow_bytes[off..off + 3].copy_from_slice(&lbl_bytes[0..3]);
                    off += 3;
                }
                flow_written += 1;
            }

            if flow_written == 0 || packet.len() + flow_bytes.len() > capacity {
                if last_valid > 0 {
                    packet.truncate(last_valid);
                    dh_offset = None;
                }
                break;
            }

            packet.extend_from_slice(&flow_bytes);
            records += flow_written;
            if let Some(dh_off) = dh_offset {
                let cur_len = u16::from_be_bytes([packet[dh_off + 2], packet[dh_off + 3]]) as usize;
                let new_len = (cur_len + flow_bytes.len()) as u16;
                packet[dh_off + 2..dh_off + 4].copy_from_slice(&new_len.to_be_bytes());
                // As C: the set ID is shown as the host reads the two octets of the packet, and the
                // length of the set includes its header of 4 octets.
                log::debug!(
                    "Flow {}/{}: r {} offset {} ie {:04x} len {}(0x{:04x})",
                    flow_written,
                    i,
                    j,
                    packet.len(),
                    u16::from_ne_bytes([packet[dh_off], packet[dh_off + 1]]),
                    new_len + 4,
                    new_len + 4
                );
            }
            last_valid = 0;
            i += 1;
        }

        if let Some(dh_off) = dh_offset {
            let pad = (4 - (packet.len() % 4)) % 4;
            if pad > 0 {
                packet.resize(packet.len() + pad, 0);
            }
            let set_len = (packet.len() - dh_off) as u16;
            packet[dh_off + 2..dh_off + 4].copy_from_slice(&set_len.to_be_bytes());
        }

        sp.param.records_sent += records as u64;
        let total_len = packet.len() as u16;
        if version == 10 {
            packet[2..4].copy_from_slice(&total_len.to_be_bytes());
        } else {
            // RFC 3954 section 5.1: the count is of all the records.
            let count = records as u16 + template_records;
            packet[2..4].copy_from_slice(&count.to_be_bytes());
            let seq = netflow9_get_next_sequence();
            packet[12..16].copy_from_slice(&seq.to_be_bytes());
        }
        log::debug!("Sending flow packet len = {}", packet.len());
        let result = if version == 10 {
            sp.target.send_ipfix(
                &mut packet,
                records as u64 + option_data_records,
                sp.target.is_loadbalance,
                &mut sp.param.ipfix_destination_records,
            )
        } else {
            sp.target.send_multi_destinations(&packet)
        };
        match result {
            // RFC 7011 section 10.4: account for the records that a destination did not get.
            Ok(failed) => sp.param.flows_dropped += failed as u64 * records as u64,
            Err(_) => return -1,
        }

        num_packets += 1;
        decrement_pkts_until_template();
        skip_template = i == 0 && with_template;
        j += i;
    }

    sp.param.flows_exported += j as u64;
    sp.param.packets_sent += num_packets as u64;

    num_packets
}

/// Sends the NetFlow v9 or IPFIX templates alone when they are old enough (RFC 7011
/// section 8.4).  Nothing is sent before they were sent with data.
pub fn send_idle_templates(
    target: &NetflowTarget,
    param: &mut FlowTrackParameters,
    ifidx: u16,
    verbose: bool,
) {
    if !ipfix_idle_templates() || !matches!(target.version, 9 | 10) || !template_timeout_passed() {
        return;
    }
    let sp = SendParameter {
        flows: &[],
        target,
        ifidx,
        param,
        verbose,
    };
    if send_flows(sp) < 0 {
        log::warn!("Unable to send templates");
    }
}

pub fn send_netflow_v9(sp: &mut SendParameter) -> i32 {
    send_ipfix_flows(sp, false, 9)
}

pub fn send_ipfix(sp: &mut SendParameter) -> i32 {
    send_ipfix_flows(sp, false, 10)
}

pub fn send_ipfix_bi(sp: &mut SendParameter) -> i32 {
    send_ipfix_flows(sp, true, 10)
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
