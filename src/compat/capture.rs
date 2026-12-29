// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The packets of the fixed flow table.

use crate::capture::{RawPacket, RawPacketEvent, packet_cb};
use crate::common::{
    ExpiryReason, FLOW_END_REASON_IDLE_TIMEOUT, FLOW_END_REASON_LACK_OF_RESOURCE, Flow, FlowKey,
    FlowLookupMode, FlowTracker,
};
use crate::expire::update_flow_expiry;
use crate::exporter::{NetflowTarget, SendParameter, send_flows};
use crate::format::format_flow_brief;
use crate::packet_parser::ParsedPacket;
use crate::stats::update_statistics;

pub fn process_raw_packet(
    tracker: &mut FlowTracker,
    scratch: &mut ParsedPacket,
    raw: RawPacketEvent,
    want_v6: bool,
    targets: &NetflowTarget,
    ifidx: u16,
) {
    let packet = RawPacket {
        linktype: raw.linktype,
        data: &raw.data,
        caplen: raw.caplen,
        orig_len: raw.orig_len,
        timestamp: raw.timestamp,
    };
    flow_cb(tracker, scratch, &packet, want_v6, targets, ifidx);
}

/// Counts and tracks one packet.
///
/// Original: capture.c, `flow_cb()`.  The work of C's `process_packet()` is in
/// `process_parsed_packet()`.
pub fn flow_cb(
    tracker: &mut FlowTracker,
    scratch: &mut ParsedPacket,
    raw: &RawPacket<'_>,
    want_v6: bool,
    targets: &NetflowTarget,
    ifidx: u16,
) {
    packet_cb(
        tracker,
        scratch,
        raw,
        want_v6,
        targets,
        |tracker, parsed| process_valid_parsed_packet(tracker, parsed, targets, ifidx),
    );
}

/// Processes a parsed packet, updating flow tracking state and exporting flows or PSAMP records as needed.
///
/// Original: capture.c, packet.c (`process_packet()`)
pub fn process_parsed_packet(
    tracker: &mut FlowTracker,
    parsed: ParsedPacket,
    want_v6: bool,
    targets: &NetflowTarget,
    ifidx: u16,
) {
    if !want_v6 && parsed.af == 10 {
        tracker.param.non_ip_packets += 1;
        return;
    }

    if tracker.param.adjust_time && tracker.param.total_packets == 0 {
        tracker.param.system_boot_time = parsed.timestamp;
    }

    // Sampling
    if tracker.param.sample_rate > 0
        && !(tracker.param.total_packets + tracker.param.non_sampled_packets)
            .is_multiple_of(tracker.param.sample_rate as u64)
    {
        tracker.param.non_sampled_packets += 1;
        return;
    }

    tracker.param.total_packets += 1;

    let timeval_packet = parsed.timestamp;
    tracker.param.last_packet_time = timeval_packet;

    // PSAMP mode is handled by flow_cb(), before the packet is parsed: the
    // parsed packet does not hold the raw packet, which is not copied for each packet.
    process_valid_parsed_packet(tracker, &parsed, targets, ifidx);
}

fn process_valid_parsed_packet(
    tracker: &mut FlowTracker,
    parsed: &ParsedPacket,
    targets: &NetflowTarget,
    ifidx: u16,
) {
    let timeval_packet = parsed.timestamp;

    // Fragment packets count
    if parsed.is_frag {
        tracker.param.frag_packets += 1;
    }

    let (key, ndx) = FlowKey::canonical(
        parsed.af,
        parsed.protocol,
        parsed.src_ip,
        parsed.dst_ip,
        parsed.src_port,
        parsed.dst_port,
        parsed.vlan_id,
        0, // outbound vlan
        parsed.src_mac,
        parsed.dst_mac,
        &parsed.mpls_labels,
        tracker.param.track_level,
    );

    // Hash lookup mode: expire resident flow on collision
    if tracker.flow_lookup == FlowLookupMode::Hash {
        let slot = key.hash_index(tracker.nbuckets);
        if let Some(resident_key) = tracker.flow_slots.get(&slot).cloned()
            && resident_key != key
            && let Some(mut resident_flow) = tracker.flows.remove(&resident_key)
        {
            if let Some(exp_key) = resident_flow.expiry_key {
                tracker.expiries.remove(&exp_key);
            }
            resident_flow.expiry_reason = ExpiryReason::Collision;
            resident_flow.flow_end_reason = FLOW_END_REASON_LACK_OF_RESOURCE;
            log::debug!("COLLISION {}", format_flow_brief(&resident_flow));
            tracker.param.flows_force_expired += 1;
            update_statistics(tracker, &resident_flow);
            if let Some(worker) = crate::exporter::export_worker::worker() {
                // -M: the thread sends the flow.
                worker.submit(vec![resident_flow], ifidx, false, &tracker.param);
            } else {
                let flow_refs = vec![&resident_flow];
                let sp = SendParameter {
                    flows: &flow_refs,
                    target: targets,
                    ifidx,
                    param: &mut tracker.param,
                    verbose: false,
                };
                let _ = send_flows(sp);
            }
        }
        tracker.flow_slots.insert(slot, key.clone());
    }

    // C counts the octets from the end of the data link header, so the MPLS label stack is
    // in them (`--mpls-octets=exclude` leaves it out).
    let octets = if tracker.param.include_mpls_octets {
        parsed.length.saturating_add(parsed.mpls_size)
    } else {
        parsed.length
    };

    // Get or create the flow.  One lookup serves a packet of a known flow: the key is
    // hashed and compared once, not by contains_key() and again by get_mut().
    match tracker.flows.get_mut(&key) {
        Some(flow) => {
            flow.octets[ndx] = flow.octets[ndx].saturating_add(octets);
            flow.packets[ndx] = flow.packets[ndx].saturating_add(1);
            flow.tcp_flags[ndx] |= parsed.tcp_flags;
            // As C (process_packet): the ToS is that of the packet that made the flow; it
            // is not changed by the next packets.
            flow.flow_last = timeval_packet;

            // Update expiry, unless the flow is to be expired at once (expires_at 0)
            if flow.expiry_key.is_none_or(|k| k.expires_at != 0) {
                update_flow_expiry(&mut tracker.expiries, &tracker.param, flow);
            }
        }
        None => {
            // As in C, the table may go over -m for the length of a batch of
            // packets; expire_over_limit() brings it back after the batch.
            let mut flow = Flow {
                flow_seq: tracker.param.next_flow_seq,
                flow_start: timeval_packet,
                flow_last: timeval_packet,
                octets: [0, 0],
                packets: [0, 0],
                tcp_flags: [0, 0],
                tos: [0, 0],
                ip6_flowlabel: [0, 0],
                src_mac: parsed.src_mac,
                dst_mac: parsed.dst_mac,
                flow_end_reason: FLOW_END_REASON_IDLE_TIMEOUT,
                key: std::sync::Arc::new(key.clone()),
                expiry_key: None,
                expiry_reason: ExpiryReason::General,
            };

            tracker.param.next_flow_seq += 1;

            flow.octets[ndx] = octets;
            flow.packets[ndx] = 1;
            flow.tcp_flags[ndx] = parsed.tcp_flags;
            flow.tos[ndx] = parsed.tos;
            flow.ip6_flowlabel[ndx] = parsed.ip6_flowlabel;

            // Set expiry
            update_flow_expiry(&mut tracker.expiries, &tracker.param, &mut flow);
            log::debug!("ADD FLOW {}", format_flow_brief(&flow));
            tracker.flows.insert(key, flow);
        }
    }
}
