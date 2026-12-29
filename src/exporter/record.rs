// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! Fixed flow record extracted from a [`LayoutFlow`], used by NetFlow v1/v5 and ntopng.

use std::net::{IpAddr, Ipv4Addr};

use crate::cache::layout::compile::Layout;
use crate::cache::layout::extract::Value;
use crate::cache::layout::table::{LayoutFlow, firsts};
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

        match layout {
            Some(layout) => from_layout_fields(flow, layout),
            None => Self::empty(flow),
        }
    }

    /// A record with the counters and the times of the flow, and nothing else.
    fn empty(flow: &LayoutFlow) -> Self {
        FlowRecord {
            af: libc::AF_INET as u16,
            protocol: 0,
            addr: [IpAddr::V4(Ipv4Addr::UNSPECIFIED); 2],
            port: [0, 0],
            tos: [0, 0],
            tcp_flags: flow.tcp_flags,
            octets: flow.octets,
            packets: flow.packets,
            vlan_id: [0, 0],
            ethermac: [[0; 6]; 2],
            flow_start: flow.flow_start,
            flow_last: flow.flow_last,
        }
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

/// The value of the element `id` of a Layout, on `side`: from the flow key, or, for a non-key
/// field, from the first packet of that side.
fn value_of(flow: &LayoutFlow, layout: &Layout, id: u16, side: usize) -> Option<Vec<u8>> {
    let mut offset = 0;
    for field in layout.fields.iter().filter(|f| f.key) {
        let length = usize::from(field.length);
        if field.ie.id == id {
            return flow.key.get(offset..offset + length).map(<[u8]>::to_vec);
        }
        offset += length;
    }
    let place = firsts(layout).iter().position(|&first| first == id)?;
    let mut out = Vec::new();
    flow.first[side].get(place)?.as_ref()?.write(&mut out);
    Some(out)
}

fn array<const N: usize>(value: Option<Vec<u8>>) -> Option<[u8; N]> {
    value?.try_into().ok()
}

/// The items of NetFlow v1 / v5 that the Layout has; the others are 0.
fn from_layout_fields(flow: &LayoutFlow, layout: &Layout) -> FlowRecord {
    let has = |ids: &[u16]| layout.fields.iter().any(|f| ids.contains(&f.ie.id));
    let mut rec = FlowRecord::empty(flow);
    // The side whose first packet gives the non-key values of the flow.
    let side = usize::from(flow.packets[0] == 0);
    // An element of the source of side 0 is that of the destination of side 1.
    let end = |source: u16, destination: u16, of: usize| {
        let id = if of == side { source } else { destination };
        let is_key = layout.fields.iter().any(|f| f.key && f.ie.id == id);
        if is_key {
            value_of(
                flow,
                layout,
                if of == 0 { source } else { destination },
                side,
            )
        } else {
            value_of(flow, layout, id, side)
        }
    };
    for of in 0..2 {
        if let Some(address) = array::<4>(end(8, 12, of)) {
            rec.addr[of] = IpAddr::from(address);
        }
        if let Some(address) = array::<16>(end(27, 28, of)) {
            rec.addr[of] = IpAddr::from(address);
            rec.af = libc::AF_INET6 as u16;
        }
        if let Some(port) = array(end(7, 11, of)) {
            rec.port[of] = u16::from_be_bytes(port);
        }
        if let Some([tos]) = array(value_of(flow, layout, 5, of)) {
            rec.tos[of] = tos;
        }
    }
    if let Some([protocol]) = array(value_of(flow, layout, 4, side)) {
        rec.protocol = protocol;
    }
    if let Some([6]) = array(value_of(flow, layout, 60, side)) {
        rec.af = libc::AF_INET6 as u16;
    }
    if !has(&[6]) {
        rec.tcp_flags = [0, 0];
    }
    if !has(&[1]) {
        rec.octets = [0, 0];
    }
    if !has(&[2]) {
        rec.packets = [0, 0];
    }
    rec
}
