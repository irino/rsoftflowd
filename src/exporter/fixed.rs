// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! Fixed NetFlow v1 / v5 exporter for [`LayoutFlow`]s.

use std::net::IpAddr;

use crate::cache::layout::compile::Layout;
use crate::cache::layout::table::{LayoutFlow, firsts};
use crate::common::FlowTrackParameters;
use crate::exporter::NetflowTarget;
use crate::exporter::export_common::{
    IPFIX_SOFTFLOWD_MAX_L4_PAYLOAD_SIZE, export_build_flow_header, ipfix_get_max_l4_payload_size,
};
use crate::exporter::record::FlowRecord;

/// Calculates max records per datagram based on `max_packet_size` or `--max-l4-payload-size`.
pub fn max_records_for_size(version: u16, max_packet_size: Option<u16>, is_ipv6: bool) -> usize {
    let standard = if version == 1 { 24 } else { 30 };
    let header_len = if version == 1 { 16 } else { 24 };
    let overhead = if is_ipv6 { 40 + 8 } else { 20 + 8 };

    let l4_payload = if let Some(mps) = max_packet_size {
        usize::from(mps).saturating_sub(overhead)
    } else {
        let current_l4 = ipfix_get_max_l4_payload_size();
        if current_l4 != IPFIX_SOFTFLOWD_MAX_L4_PAYLOAD_SIZE {
            current_l4
        } else {
            return standard;
        }
    };

    (l4_payload.saturating_sub(header_len) / 48)
        .min(standard)
        .max(1)
}

#[derive(Clone, Debug)]
pub struct FixedEncoder {
    pub version: u16,
    pub if_index: u32,
    pub max_packet_size: Option<u16>,
    pub first_ies: Vec<u16>,
    pub layout: Option<Layout>,
}

impl FixedEncoder {
    pub fn new(layout: &Layout, version: u16, if_index: u32) -> Self {
        let first_ies = firsts(layout);
        FixedEncoder {
            version,
            if_index,
            max_packet_size: None,
            first_ies,
            layout: Some(layout.clone()),
        }
    }

    pub fn preset(version: u16, if_index: u32) -> Self {
        FixedEncoder {
            version,
            if_index,
            max_packet_size: None,
            first_ies: vec![5],
            layout: None,
        }
    }

    pub fn build_and_send(
        &self,
        flows: &[&LayoutFlow],
        target: &NetflowTarget,
        param: &mut FlowTrackParameters,
    ) -> i32 {
        let is_ipv6 = target
            .destinations
            .first()
            .is_some_and(|d| d.arg.contains(':'));
        let maxflows = max_records_for_size(self.version, self.max_packet_size, is_ipv6);

        let mut packet = vec![0u8; 1500];
        let mut num_packets = 0;
        let mut offset = 0;
        let mut j = 0;

        for layout_flow in flows {
            let rec =
                FlowRecord::from_layout_flow(layout_flow, &self.first_ies, self.layout.as_ref());
            if rec.af != libc::AF_INET as u16 {
                continue;
            }

            for k in 0..2 {
                if rec.octets[k] == 0 {
                    continue;
                }

                if j >= maxflows {
                    if send_fixed_packet(target, param, &mut packet, offset, j as u16) < 0 {
                        return -1;
                    }
                    j = 0;
                    num_packets += 1;
                }

                if j == 0 {
                    packet.clear();
                    offset = export_build_flow_header(&mut packet, self.version, param);
                    packet.resize(offset + 48, 0);
                } else {
                    packet.resize(offset + 48, 0);
                }

                let other = k ^ 1;
                let (src_ip, dst_ip) = match (rec.addr[k], rec.addr[other]) {
                    (IpAddr::V4(src), IpAddr::V4(dst)) => (src.octets(), dst.octets()),
                    _ => continue,
                };

                let is_icmp = rec.protocol == libc::IPPROTO_ICMP as u8;
                let (src_port, dst_port) = if is_icmp {
                    (0u16, rec.port[1])
                } else {
                    (rec.port[k], rec.port[other])
                };

                // Common fields (36 bytes)
                packet[offset..offset + 4].copy_from_slice(&src_ip);
                packet[offset + 4..offset + 8].copy_from_slice(&dst_ip);
                packet[offset + 8..offset + 12].fill(0); // nextHop
                packet[offset + 12..offset + 14]
                    .copy_from_slice(&(self.if_index as u16).to_be_bytes());
                packet[offset + 14..offset + 16]
                    .copy_from_slice(&(self.if_index as u16).to_be_bytes());
                packet[offset + 16..offset + 20]
                    .copy_from_slice(&((rec.packets[k] & 0xffff_ffff) as u32).to_be_bytes());
                packet[offset + 20..offset + 24]
                    .copy_from_slice(&((rec.octets[k] & 0xffff_ffff) as u32).to_be_bytes());

                let start_ms = rec.flow_start.sub_ms(&param.system_boot_time);
                let last_ms = rec.flow_last.sub_ms(&param.system_boot_time);
                packet[offset + 24..offset + 28].copy_from_slice(&start_ms.to_be_bytes());
                packet[offset + 28..offset + 32].copy_from_slice(&last_ms.to_be_bytes());
                packet[offset + 32..offset + 34].copy_from_slice(&src_port.to_be_bytes());
                packet[offset + 34..offset + 36].copy_from_slice(&dst_port.to_be_bytes());

                // Tail fields (12 bytes)
                let tail_start = offset + 36;
                if self.version == 1 {
                    packet[tail_start..tail_start + 2].fill(0);
                    packet[tail_start + 2] = rec.protocol;
                    packet[tail_start + 3] = rec.tos[k];
                    packet[tail_start + 4] = rec.tcp_flags[k] as u8;
                    packet[tail_start + 5..tail_start + 12].fill(0);
                } else {
                    // v5
                    packet[tail_start] = 0;
                    packet[tail_start + 1] = rec.tcp_flags[k] as u8;
                    packet[tail_start + 2] = rec.protocol;
                    packet[tail_start + 3] = rec.tos[k];
                    packet[tail_start + 4..tail_start + 12].fill(0);
                }

                offset += 48;
                j += 1;
            }
        }

        if j != 0 {
            if send_fixed_packet(target, param, &mut packet, offset, j as u16) < 0 {
                return -1;
            }
            num_packets += 1;
        }

        param.packets_sent += num_packets as u64;
        num_packets
    }
}

fn send_fixed_packet(
    target: &NetflowTarget,
    param: &mut FlowTrackParameters,
    packet: &mut [u8],
    offset: usize,
    count: u16,
) -> i32 {
    param.records_sent += count as u64;
    let count_bytes = count.to_be_bytes();
    packet[2..4].copy_from_slice(&count_bytes);
    log::debug!("Sending flow packet len = {offset}");
    match target.send_multi_destinations(&packet[..offset]) {
        Ok(failed) => param.flows_dropped += failed as u64 * count as u64,
        Err(_) => return -1,
    }
    param.flows_exported += count as u64;
    0
}
