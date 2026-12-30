// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2002 Damien Miller <djm@mindrot.org>
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The statistics of the fixed flow table.

use crate::cache::layout::run::LayoutSummary;
use crate::common::{ExpiryReason, Flow, FlowLookupMode};
use crate::compat::flow::FlowTracker;
use crate::format::format_flow;
use crate::stats::{statistics_body, with_header};

/// Updates the global statistics with a flow that is being expired.
///
/// Original: stats.c, update_statistics() and update_expiry_stats()
pub fn update_statistics(tracker: &mut FlowTracker, flow: &Flow) {
    tracker.param.flows_expired += 1;
    tracker.param.flows_pp[flow.key.protocol as usize % 256] += 1;

    let duration_sec = (flow.flow_last.tv_sec - flow.flow_start.tv_sec) as f64
        + ((flow.flow_last.tv_usec - flow.flow_start.tv_usec) as f64 / 1_000_000.0);
    let duration_sec = duration_sec.max(0.0);

    let n = tracker.param.flows_expired as f64;
    tracker.param.duration.update(duration_sec, n);

    let proto_n = tracker.param.flows_pp[flow.key.protocol as usize % 256] as f64;
    tracker.param.duration_pp[flow.key.protocol as usize % 256].update(duration_sec, proto_n);

    let octets = (flow.octets[0] + flow.octets[1]) as f64;
    tracker.param.octets.update(octets, n);
    tracker.param.octets_pp[flow.key.protocol as usize % 256] += octets as u64;

    let packets = (flow.packets[0] + flow.packets[1]) as f64;
    tracker.param.packets.update(packets, n);
    tracker.param.packets_pp[flow.key.protocol as usize % 256] += packets as u64;

    // Expiry reasons
    match flow.expiry_reason {
        ExpiryReason::General => tracker.param.expired_general += 1,
        ExpiryReason::Tcp => tracker.param.expired_tcp += 1,
        ExpiryReason::TcpRst => tracker.param.expired_tcp_rst += 1,
        ExpiryReason::TcpFin => tracker.param.expired_tcp_fin += 1,
        ExpiryReason::Udp => tracker.param.expired_udp += 1,
        ExpiryReason::Icmp => tracker.param.expired_icmp += 1,
        ExpiryReason::MaxLife => tracker.param.expired_maxlife += 1,
        ExpiryReason::OverBytes => tracker.param.expired_overbytes += 1,
        ExpiryReason::Overflows => tracker.param.expired_maxflows += 1,
        ExpiryReason::Flush => tracker.param.expired_flush += 1,
        ExpiryReason::Collision => tracker.param.expired_collision += 1,
    }
}

pub fn render_statistics(tracker: &FlowTracker, pcap_stats: Option<(u64, u64, u64)>) -> String {
    render_statistics_of(tracker, pcap_stats, None)
}

/// As `render_statistics()`, for a run of a Layout when `layout` is given.
pub fn render_statistics_of(
    tracker: &FlowTracker,
    pcap_stats: Option<(u64, u64, u64)>,
    layout: Option<LayoutSummary>,
) -> String {
    let body = render_statistics_body_of(tracker, pcap_stats, layout);
    with_header(&tracker.param, body)
}

/// The statistics without the header: what C writes at the end of a file (stats.c,
/// statistics()).
pub fn render_statistics_body(
    tracker: &FlowTracker,
    pcap_stats: Option<(u64, u64, u64)>,
) -> String {
    render_statistics_body_of(tracker, pcap_stats, None)
}

/// As `render_statistics_body()`, for a run of a Layout when `layout` is given.
pub fn render_statistics_body_of(
    tracker: &FlowTracker,
    pcap_stats: Option<(u64, u64, u64)>,
    layout: Option<LayoutSummary>,
) -> String {
    let active = layout.map_or(tracker.flows.len(), |c| c.active_flows);
    let mut table_line = None;
    if layout.is_none() && tracker.flow_lookup != FlowLookupMode::Tree {
        // C: flow_table_bytes = buckets * sizeof (pointer)
        let size_bytes = tracker.nbuckets as usize * 8;
        let size_kb = size_bytes / 1024;
        let size_str = if size_kb > 0 {
            format!("{} KiB", size_kb)
        } else {
            format!("{} B", size_bytes)
        };
        let (used, maxdepth) = tracker.table_usage();
        table_line = Some(format!(
            "Flow table: {}, {} buckets ({}), {} in use, max depth {}, {} collisions\n",
            tracker.flow_lookup.name(),
            tracker.nbuckets,
            size_str,
            used,
            maxdepth,
            tracker.param.expired_collision
        ));
    }

    statistics_body(
        &tracker.param,
        tracker.flow_lookup,
        pcap_stats,
        active,
        layout,
        table_line,
    )
}

/// Original: `dump_flows()` in `stats.c`.
pub fn render_dump_flows(tracker: &FlowTracker) -> String {
    let mut out = String::new();
    let now = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(_) => 0,
    };

    // As C (stats.c, dump_flows()): in the order of the expiry events, not in the
    // (random) order of a hash table.
    for (exp, flow_key) in tracker.expiries.iter() {
        let Some(flow) = tracker.flows.get(flow_key) else {
            continue;
        };
        out.push_str(&format!("ACTIVE {}\n", format_flow(flow)));
        let expires_in = exp.expires_at as i64 - now;
        if expires_in < 0 {
            out.push_str(&format!(
                "EXPIRY EVENT for flow {} now{}\n",
                flow.flow_seq,
                if exp.expires_at == 0 { " (FORCED)" } else { "" }
            ));
        } else {
            out.push_str(&format!(
                "EXPIRY EVENT for flow {} in {} seconds\n",
                flow.flow_seq, expires_in
            ));
        }
        out.push('\n');
    }
    out
}
