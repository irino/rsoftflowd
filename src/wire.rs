// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The layouts of the headers and records on the wire, so that their sizes and offsets are
//! written as `size_of` and `offset_of!`, as `sizeof` and `offsetof` in C.  Every field is an
//! array of octets, so that the structures have no padding.  They are not instantiated.

#![allow(dead_code)]

use std::mem::size_of;

/// An IPv4 header without options (RFC 791).
#[repr(C)]
pub struct Ipv4Header {
    version_ihl: u8,
    tos: u8,
    total_length: [u8; 2],
    identification: [u8; 2],
    fragment: [u8; 2],
    ttl: u8,
    protocol: u8,
    checksum: [u8; 2],
    source: [u8; 4],
    destination: [u8; 4],
}

/// An IPv6 header without extension headers (RFC 8200).
#[repr(C)]
pub struct Ipv6Header {
    version_class_label: [u8; 4],
    payload_length: [u8; 2],
    next_header: u8,
    hop_limit: u8,
    source: [u8; 16],
    destination: [u8; 16],
}

/// A UDP header (RFC 768).
#[repr(C)]
pub struct UdpHeader {
    source_port: [u8; 2],
    destination_port: [u8; 2],
    length: [u8; 2],
    checksum: [u8; 2],
}

#[repr(C)]
pub struct NetflowV1Header {
    pub version: [u8; 2],
    pub count: [u8; 2],
    pub sys_uptime: [u8; 4],
    pub unix_secs: [u8; 4],
    pub unix_nsecs: [u8; 4],
}

#[repr(C)]
pub struct NetflowV5Header {
    pub version: [u8; 2],
    pub count: [u8; 2],
    pub sys_uptime: [u8; 4],
    pub unix_secs: [u8; 4],
    pub unix_nsecs: [u8; 4],
    pub flow_sequence: [u8; 4],
    pub engine_type: u8,
    pub engine_id: u8,
    pub sampling: [u8; 2],
}

#[repr(C)]
pub struct NetflowV1Record {
    pub source_address: [u8; 4],
    pub destination_address: [u8; 4],
    pub next_hop: [u8; 4],
    pub input_interface: [u8; 2],
    pub output_interface: [u8; 2],
    pub packets: [u8; 4],
    pub octets: [u8; 4],
    pub first: [u8; 4],
    pub last: [u8; 4],
    pub source_port: [u8; 2],
    pub destination_port: [u8; 2],
    pub pad1: [u8; 2],
    pub protocol: u8,
    pub tos: u8,
    pub tcp_flags: u8,
    pub pad2: [u8; 7],
}

/// The members up to `destination_port` are at the offsets of `NetflowV1Record`.
#[repr(C)]
pub struct NetflowV5Record {
    pub source_address: [u8; 4],
    pub destination_address: [u8; 4],
    pub next_hop: [u8; 4],
    pub input_interface: [u8; 2],
    pub output_interface: [u8; 2],
    pub packets: [u8; 4],
    pub octets: [u8; 4],
    pub first: [u8; 4],
    pub last: [u8; 4],
    pub source_port: [u8; 2],
    pub destination_port: [u8; 2],
    pub pad1: u8,
    pub tcp_flags: u8,
    pub protocol: u8,
    pub tos: u8,
    pub source_as: [u8; 2],
    pub destination_as: [u8; 2],
    pub source_mask: u8,
    pub destination_mask: u8,
    pub pad2: [u8; 2],
}

/// The IP and UDP headers of an export datagram over IPv4, and over IPv6.
pub const fn ip_udp_header_size(is_ipv6: bool) -> usize {
    let ip = if is_ipv6 {
        size_of::<Ipv6Header>()
    } else {
        size_of::<Ipv4Header>()
    };
    ip + size_of::<UdpHeader>()
}

/// The records of a NetFlow v1 datagram, at most.
pub const NETFLOW_V1_MAX_RECORDS: usize = 24;
/// The records of a NetFlow v5 datagram, at most.
pub const NETFLOW_V5_MAX_RECORDS: usize = 30;
/// The size of a record of NetFlow v1 and of v5.
pub const NETFLOW_RECORD_SIZE: usize = size_of::<NetflowV5Record>();

/// The range of a member of a NetFlow record; v1 has these members at the offsets of v5.
macro_rules! member {
    ($name:ident) => {{
        const fn size<const N: usize>(_: fn(&$crate::wire::NetflowV5Record) -> &[u8; N]) -> usize {
            N
        }
        let start = ::std::mem::offset_of!($crate::wire::NetflowV5Record, $name);
        start..start + size(|r| &r.$name)
    }};
}

pub(crate) use member;

const _: () = {
    assert!(size_of::<Ipv4Header>() == 20);
    assert!(size_of::<Ipv6Header>() == 40);
    assert!(size_of::<UdpHeader>() == 8);
    assert!(size_of::<NetflowV1Header>() == 16);
    assert!(size_of::<NetflowV5Header>() == 24);
    assert!(size_of::<NetflowV1Record>() == 48);
    assert!(size_of::<NetflowV5Record>() == 48);
};
