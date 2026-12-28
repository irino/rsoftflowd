// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2002 Damien Miller <djm@mindrot.org>
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The NetFlow v9 and IPFIX export of the fixed Templates, from the flows of the fixed flow
//! table.  The daemon exports these versions from a Cache Layout instead; this path is kept
//! to compare the two.

use crate::common::FlowTrackParameters;
use crate::compat::export_template::{build_templates, put_templates};
use crate::exporter::export::{ExportCtx, emit_group};
use crate::exporter::export_common::*;
use crate::exporter::{NetflowTarget, SendParameter, send_flows};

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

    if pkts_until_template() <= 0 {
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
            && (pkts_until_template() <= 0 || template_timeout_passed());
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
