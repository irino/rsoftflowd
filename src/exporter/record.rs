// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! Fixed flow record extracted from a [`LayoutFlow`], used by NetFlow v1/v5 and ntopng.

use std::net::{IpAddr, Ipv4Addr};

use crate::cache::layout::compile::Layout;
use crate::cache::layout::extract::Value;
use crate::cache::layout::table::LayoutFlow;
use crate::common::TimeVal;

/// A fixed flow record representation extracted from a [`LayoutFlow`].
///
/// Both sides (0 and 1) are stored for bidirectional tracking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowRecord {
    pub af: u16,
    pub protocol: u8,
    pub addr: [IpAddr; 2],
    pub port: [u16; 2],
    pub tos: [u8; 2],
    pub tcp_flags: [u16; 2],
    pub octets: [u64; 2],
    pub packets: [u64; 2],
    pub vlan_id: [u16; 2],
    pub ethermac: [[u8; 6]; 2],
    pub flow_start: TimeVal,
    pub flow_last: TimeVal,
}

impl FlowRecord {
    pub fn from_layout_flow(flow: &LayoutFlow, first_ies: &[u16], layout: Option<&Layout>) -> Self {
        if let Some(ends) = &flow.endpoints {
            let tos = extract_tos_from_first(flow, first_ies);
            return FlowRecord {
                af: ends.key.af,
                protocol: ends.key.protocol,
                addr: ends.key.addr,
                port: ends.key.port,
                tos,
                tcp_flags: flow.tcp_flags,
                octets: flow.octets,
                packets: flow.packets,
                vlan_id: ends.key.vlanid,
                ethermac: ends.key.ethermac,
                flow_start: flow.flow_start,
                flow_last: flow.flow_last,
            };
        }

        let mut rec = FlowRecord {
            af: libc::AF_INET as u16,
            protocol: 0,
            addr: [
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            ],
            port: [0, 0],
            tos: extract_tos_from_first(flow, first_ies),
            tcp_flags: flow.tcp_flags,
            octets: flow.octets,
            packets: flow.packets,
            vlan_id: [0, 0],
            ethermac: [[0; 6]; 2],
            flow_start: flow.flow_start,
            flow_last: flow.flow_last,
        };

        if let Some(layout) = layout {
            extract_from_layout_key(flow, layout, &mut rec);
        }

        rec
    }
}

fn extract_tos_from_first(flow: &LayoutFlow, first_ies: &[u16]) -> [u8; 2] {
    let mut tos = [0u8, 0u8];
    if let Some(pos) = first_ies.iter().position(|&id| id == 5) {
        for (side, item) in tos.iter_mut().enumerate() {
            if let Some(Some(Value::U8(val))) = flow.first.get(side).and_then(|f| f.get(pos)) {
                *item = *val;
            }
        }
    }
    tos
}

fn extract_from_layout_key(flow: &LayoutFlow, layout: &Layout, rec: &mut FlowRecord) {
    let mut offset = 0;
    for field in layout.fields.iter().filter(|f| f.key) {
        let len = usize::from(field.length);
        if offset + len > flow.key.len() {
            break;
        }
        let slice = &flow.key[offset..offset + len];
        match field.ie.id {
            4 if len == 1 => rec.protocol = slice[0],
            5 if len == 1 => {
                rec.tos[0] = slice[0];
            }
            7 if len == 2 => rec.port[0] = u16::from_be_bytes([slice[0], slice[1]]),
            11 if len == 2 => rec.port[1] = u16::from_be_bytes([slice[0], slice[1]]),
            8 if len == 4 => {
                rec.af = libc::AF_INET as u16;
                rec.addr[0] = IpAddr::V4(Ipv4Addr::new(slice[0], slice[1], slice[2], slice[3]));
            }
            12 if len == 4 => {
                rec.af = libc::AF_INET as u16;
                rec.addr[1] = IpAddr::V4(Ipv4Addr::new(slice[0], slice[1], slice[2], slice[3]));
            }
            27 if len == 16 => {
                rec.af = libc::AF_INET6 as u16;
                let octets: [u8; 16] = slice.try_into().unwrap_or([0; 16]);
                rec.addr[0] = IpAddr::V6(octets.into());
            }
            28 if len == 16 => {
                rec.af = libc::AF_INET6 as u16;
                let octets: [u8; 16] = slice.try_into().unwrap_or([0; 16]);
                rec.addr[1] = IpAddr::V6(octets.into());
            }
            58 if len == 2 => rec.vlan_id[0] = u16::from_be_bytes([slice[0], slice[1]]),
            59 if len == 2 => rec.vlan_id[1] = u16::from_be_bytes([slice[0], slice[1]]),
            56 if len == 6 => rec.ethermac[0].copy_from_slice(slice),
            57 if len == 6 => rec.ethermac[1].copy_from_slice(slice),
            60 if len == 1 => {
                if slice[0] == 6 {
                    rec.af = libc::AF_INET6 as u16;
                } else if slice[0] == 4 {
                    rec.af = libc::AF_INET as u16;
                }
            }
            _ => {}
        }
        offset += len;
    }
}
