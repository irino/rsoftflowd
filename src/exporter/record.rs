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

/// The identifiers of the IANA Information Elements that NetFlow v1 / v5 have items for.
pub(crate) mod element {
    pub const OCTET_DELTA_COUNT: u16 = 1;
    pub const PACKET_DELTA_COUNT: u16 = 2;
    pub const PROTOCOL: u16 = 4;
    pub const IP_CLASS_OF_SERVICE: u16 = 5;
    pub const TCP_CONTROL_BITS: u16 = 6;
    pub const SOURCE_PORT: u16 = 7;
    pub const SOURCE_IPV4: u16 = 8;
    pub const INGRESS_INTERFACE: u16 = 10;
    pub const DESTINATION_PORT: u16 = 11;
    pub const DESTINATION_IPV4: u16 = 12;
    pub const EGRESS_INTERFACE: u16 = 14;
    pub const SOURCE_IPV6: u16 = 27;
    pub const DESTINATION_IPV6: u16 = 28;
    pub const IP_VERSION: u16 = 60;
    pub const SOURCE_MAC: u16 = 56;
    pub const VLAN_ID: u16 = 58;
    pub const DESTINATION_MAC: u16 = 80;
    /// flowStartSysUpTime and flowStart{Seconds,Milliseconds,Microseconds,Nanoseconds}.
    pub const FLOW_START_TIMES: [u16; 5] = [22, 150, 152, 154, 156];
    /// flowEndSysUpTime and flowEnd{Seconds,Milliseconds,Microseconds,Nanoseconds}.
    pub const FLOW_END_TIMES: [u16; 5] = [21, 151, 153, 155, 157];
}

/// The value of ipVersion for IPv6.
const IPV6: u8 = 6;

fn extract_tos_from_first(flow: &LayoutFlow, first_ies: &[u16]) -> [u8; 2] {
    let mut tos = [0u8, 0u8];
    if let Some(pos) = first_ies
        .iter()
        .position(|&id| id == element::IP_CLASS_OF_SERVICE)
    {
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
        if let Some(address) = array::<4>(end(element::SOURCE_IPV4, element::DESTINATION_IPV4, of))
        {
            rec.addr[of] = IpAddr::from(address);
        }
        if let Some(address) = array::<16>(end(element::SOURCE_IPV6, element::DESTINATION_IPV6, of))
        {
            rec.addr[of] = IpAddr::from(address);
            rec.af = libc::AF_INET6 as u16;
        }
        if let Some(port) = array(end(element::SOURCE_PORT, element::DESTINATION_PORT, of)) {
            rec.port[of] = u16::from_be_bytes(port);
        }
        if let Some([tos]) = array(value_of(flow, layout, element::IP_CLASS_OF_SERVICE, of)) {
            rec.tos[of] = tos;
        }
    }
    // The items that only ntopng has.
    for of in 0..2 {
        if let Some(vlan) = array(value_of(flow, layout, element::VLAN_ID, of)) {
            rec.vlan_id[of] = u16::from_be_bytes(vlan);
        }
        if let Some(mac) = array(end(element::SOURCE_MAC, element::DESTINATION_MAC, of)) {
            rec.ethermac[of] = mac;
        }
    }
    if let Some([protocol]) = array(value_of(flow, layout, element::PROTOCOL, side)) {
        rec.protocol = protocol;
    }
    if let Some([IPV6]) = array(value_of(flow, layout, element::IP_VERSION, side)) {
        rec.af = libc::AF_INET6 as u16;
    }
    if !has(&[element::TCP_CONTROL_BITS]) {
        rec.tcp_flags = [0, 0];
    }
    if !has(&[element::OCTET_DELTA_COUNT]) {
        rec.octets = [0, 0];
    }
    if !has(&[element::PACKET_DELTA_COUNT]) {
        rec.packets = [0, 0];
    }
    rec
}
