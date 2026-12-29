// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! Fixed NetFlow v1 / v5 exporter for [`LayoutFlow`]s.

use std::net::IpAddr;

use crate::cache::layout::compile::Layout;
use crate::cache::layout::table::{LayoutFlow, firsts};
use crate::common::FlowTrackParameters;
use crate::exporter::NetflowTarget;
use crate::exporter::export_common::export_build_flow_header;
use crate::exporter::record::FlowRecord;

/// The records of one datagram.  `max_packet_size` is `maxPacketSize`, the largest IP packet,
/// and `max_l4_payload` is `--max-l4-payload-size`; with neither it is the number of the format.
pub fn max_records_for_size(
    version: u16,
    max_packet_size: Option<u16>,
    max_l4_payload: Option<usize>,
    is_ipv6: bool,
) -> usize {
    let standard = if version == 1 { 24 } else { 30 };
    let header_len = if version == 1 { 16 } else { 24 };
    let overhead = if is_ipv6 { 40 + 8 } else { 20 + 8 };

    let l4_payload = match max_packet_size {
        Some(size) if size > 0 => Some(usize::from(size).saturating_sub(overhead)),
        _ => max_l4_payload,
    };
    l4_payload.map_or(standard, |payload| {
        (payload.saturating_sub(header_len) / 48).clamp(1, standard)
    })
}

#[derive(Clone, Debug)]
pub struct FixedEncoder {
    pub version: u16,
    pub if_index: u32,
    pub max_packet_size: Option<u16>,
    pub max_l4_payload: Option<usize>,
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
            max_l4_payload: None,
            first_ies,
            layout: Some(layout.clone()),
        }
    }

    pub fn preset(version: u16, if_index: u32) -> Self {
        FixedEncoder {
            version,
            if_index,
            max_packet_size: None,
            max_l4_payload: None,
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
        let is_ipv6 = target.destinations.iter().any(|d| d.arg.starts_with('['));
        let maxflows = max_records_for_size(
            self.version,
            self.max_packet_size,
            self.max_l4_payload,
            is_ipv6,
        );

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
                if layout_flow.packets[k] == 0 {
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
                packet[offset + 16..offset + 20].copy_from_slice(
                    &u32::try_from(rec.packets[k])
                        .unwrap_or(u32::MAX)
                        .to_be_bytes(),
                );
                packet[offset + 20..offset + 24].copy_from_slice(
                    &u32::try_from(rec.octets[k])
                        .unwrap_or(u32::MAX)
                        .to_be_bytes(),
                );

                // flowStart / flowEnd of any unit; without one in the Layout the time is 0.
                let has = |ids: &[u16]| {
                    self.layout
                        .as_ref()
                        .is_none_or(|l| l.fields.iter().any(|f| ids.contains(&f.ie.id)))
                };
                let start_ms = if has(&[22, 150, 152, 154, 156]) {
                    rec.flow_start.sub_ms(&param.system_boot_time)
                } else {
                    0
                };
                let last_ms = if has(&[21, 151, 153, 155, 157]) {
                    rec.flow_last.sub_ms(&param.system_boot_time)
                } else {
                    0
                };
                if !has(&[10]) {
                    packet[offset + 12..offset + 14].fill(0);
                }
                if !has(&[14]) {
                    packet[offset + 14..offset + 16].fill(0);
                }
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

#[cfg(test)]
mod tests {
    use super::max_records_for_size;

    #[test]
    fn the_records_of_a_datagram_fit_max_packet_size() {
        let records = |size, v6| max_records_for_size(5, size, None, v6);
        assert_eq!(records(None, false), 30);
        assert_eq!(records(Some(0), false), 30);
        // 28 + 24 + 30 * 48 = 1492.
        assert_eq!(records(Some(1492), false), 30);
        assert_eq!(records(Some(1456), false), 29);
        assert_eq!(records(Some(1492), true), 29);
        assert_eq!(records(Some(500), false), 9);
        assert_eq!(records(Some(20), false), 1);
        assert_eq!(max_records_for_size(5, None, Some(1428), false), 29);
        assert_eq!(max_records_for_size(1, None, None, false), 24);
    }
}
