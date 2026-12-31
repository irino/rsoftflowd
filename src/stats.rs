// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2002 Damien Miller <djm@mindrot.org>
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The statistics of the expired flows, and the text of the statistics, of the timeouts and of the
//! flows for the control socket and the end of the run.
//!
//! Original: `stats.c`.
use crate::cache::run::LayoutSummary;
use crate::common::FlowTrackParameters;
#[cfg(feature = "softflowd_compat")]
pub use crate::compat::stats::{
    render_dump_flows, render_statistics, render_statistics_body, render_statistics_body_of,
    render_statistics_of, update_statistics,
};
use crate::format::format_time;

/// Reads the protocols database: the name of the first entry of each number.
///
/// The format of a line is "name number [alias ...]", and "#" starts a
/// comment, as in `/etc/protocols`.
fn parse_protocols(text: &str) -> std::collections::HashMap<u8, String> {
    let mut names = std::collections::HashMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut fields = line.split_whitespace();
        if let (Some(name), Some(number)) = (fields.next(), fields.next())
            && let Ok(number) = number.parse::<u8>()
        {
            // getprotobynumber() returns the first entry of a number.
            names.entry(number).or_insert_with(|| name.to_string());
        }
    }
    names
}

/// The name of an IP protocol for the per-protocol statistics.
///
/// Like C (`getprotobynumber()`), the name comes from `/etc/protocols`.
/// Where the file has no entry, for example in a container without it, the
/// names of the common protocols are used, and otherwise "Unknown".
fn protocol_name(protocol: u8) -> String {
    static DATABASE: std::sync::OnceLock<std::collections::HashMap<u8, String>> =
        std::sync::OnceLock::new();
    let database = DATABASE.get_or_init(|| {
        std::fs::read_to_string("/etc/protocols")
            .map(|text| parse_protocols(&text))
            .unwrap_or_default()
    });
    if let Some(name) = database.get(&protocol) {
        return name.clone();
    }
    match protocol {
        1 => "icmp",
        6 => "tcp",
        17 => "udp",
        58 => "ipv6-icmp",
        _ => "Unknown",
    }
    .to_string()
}

/// Reads `/etc/protocols` now.  A daemon calls this before it changes its root directory, as C
/// calls `setprotoent(1)` before `drop_privs()`: after the `chroot` the file is not there, and
/// the names would be those of the common protocols only.
pub fn load_protocol_names() {
    let _ = protocol_name(0);
}

/// The reply of the control socket: the header of control.c, then the statistics.
/// The statistics of a run of a Layout, with the header.
pub fn render_layout_statistics(
    p: &FlowTrackParameters,
    pcap_stats: Option<(u64, u64, u64)>,
    layout: LayoutSummary,
) -> String {
    with_header(p, render_layout_statistics_body(p, pcap_stats, layout))
}

/// The statistics of a run of a Layout, without the header.
pub fn render_layout_statistics_body(
    p: &FlowTrackParameters,
    pcap_stats: Option<(u64, u64, u64)>,
    layout: LayoutSummary,
) -> String {
    let active = layout.active_flows;
    statistics_body(p, p.flow_lookup, pcap_stats, active, Some(layout), None)
}

/// Puts the header of the statistics before `body`.
pub fn with_header(p: &FlowTrackParameters, body: String) -> String {
    let start_time_str = format_time(p.system_boot_time.tv_sec);
    format!("Accumulated statistics since {start_time_str} UTC:\n{body}")
}

/// `active` is the number of flows in the table, and `table_line` the line about the fixed
/// flow table.
pub(crate) fn statistics_body(
    p: &FlowTrackParameters,
    lookup: crate::common::FlowLookupMode,
    pcap_stats: Option<(u64, u64, u64)>,
    active: usize,
    layout: Option<LayoutSummary>,
    table_line: Option<String>,
) -> String {
    let mut out = String::new();

    out.push_str(&format!("Number of active flows: {}\n", active));
    out.push_str(&format!("Packets processed: {}\n", p.total_packets));
    if p.non_sampled_packets > 0 {
        out.push_str(&format!("Packets non-sampled: {}\n", p.non_sampled_packets));
    }
    if p.unselected_packets > 0 {
        out.push_str(&format!("Packets not selected: {}\n", p.unselected_packets));
    }
    out.push_str(&format!("Fragments: {}\n", p.frag_packets));
    out.push_str(&format!(
        "Ignored packets: {} ({} non-IP, {} too short)\n",
        p.non_ip_packets + p.bad_packets,
        p.non_ip_packets,
        p.bad_packets
    ));
    if let Some(c) = layout {
        out.push_str(&format!(
            "Packets not matching the cacheLayout: {}\n",
            c.not_matching
        ));
        if c.not_created > 0 {
            out.push_str(&format!(
                "Packets of flows not created (permanentCache full): {}\n",
                c.not_created
            ));
        }
        if c.too_large > 0 {
            out.push_str(&format!(
                "Packets too large for the cacheLayout: {}\n",
                c.too_large
            ));
        }
    }
    out.push_str(&format!(
        "Flows expired: {} ({} forced)\n",
        p.flows_expired, p.flows_force_expired
    ));
    out.push_str(&format!(
        "Flows exported: {} ({} records) in {} packets ({} failures)\n",
        p.flows_exported, p.records_sent, p.packets_sent, p.flows_dropped
    ));

    if let Some(line) = table_line {
        out.push_str(&line);
    }

    if let Some((recv, drop, ifdrop)) = pcap_stats {
        out.push_str(&format!("Packets received by libpcap: {}\n", recv));
        out.push_str(&format!("Packets dropped by libpcap: {}\n", drop));
        out.push_str(&format!("Packets dropped by interface: {}\n", ifdrop));
    }

    out.push('\n');

    if p.flows_expired > 0 {
        out.push_str("Expired flow statistics:  minimum       average       maximum\n");
        out.push_str(&format!(
            "  Flow bytes:        {:12.0}  {:12.0}  {:12.0}\n",
            p.octets.min, p.octets.mean, p.octets.max
        ));
        out.push_str(&format!(
            "  Flow packets:      {:12.0}  {:12.0}  {:12.0}\n",
            p.packets.min, p.packets.mean, p.packets.max
        ));
        out.push_str(&format!(
            "  Duration:          {:12.2}s {:12.2}s {:12.2}s\n",
            p.duration.min, p.duration.mean, p.duration.max
        ));
        out.push('\n');

        out.push_str("Expired flow reasons:\n");
        out.push_str(&format!(
            "       tcp = {:9}   tcp.rst = {:9}   tcp.fin = {:9}\n",
            p.expired_tcp, p.expired_tcp_rst, p.expired_tcp_fin
        ));
        out.push_str(&format!(
            "       udp = {:9}      icmp = {:9}   general = {:9}\n",
            p.expired_udp, p.expired_icmp, p.expired_general
        ));
        out.push_str(&format!("   maxlife = {:9}\n", p.expired_maxlife));
        out.push_str(&format!("over 2 GiB = {:9}\n", p.expired_overbytes));
        out.push_str(&format!("  maxflows = {:9}\n", p.expired_maxflows));
        out.push_str(&format!("   flushed = {:9}\n", p.expired_flush));
        if lookup == crate::common::FlowLookupMode::Hash {
            out.push_str(&format!(" collision = {:9}\n", p.expired_collision));
        }
        // A Layout that has no protocolIdentifier key has no statistics by protocol.
        if layout.is_some() && !p.packets_pp.iter().any(|&n| n > 0) {
            return out;
        }
        out.push('\n');

        out.push_str("Per-protocol statistics:     Octets      Packets   Avg Life    Max Life\n");
        for i in 0..256 {
            if p.packets_pp[i] > 0 {
                let proto_str = format!("{} ({})", protocol_name(i as u8), i);
                out.push_str(&format!(
                    "  {:>17}: {:14} {:12}   {:>8.2}s {:>10.2}s\n",
                    proto_str,
                    p.octets_pp[i],
                    p.packets_pp[i],
                    p.duration_pp[i].mean,
                    p.duration_pp[i].max
                ));
            }
        }
    }

    out
}

/// Original: `print_timeouts()` in `stats.c`.
pub fn render_timeouts(state: &impl AsRef<FlowTrackParameters>) -> String {
    let p = state.as_ref();
    // C (stats.c): the labels are right-aligned to 22 columns.
    let rows = [
        ("TCP timeout", p.tcp_timeout),
        ("TCP post-RST timeout", p.tcp_rst_timeout),
        ("TCP post-FIN timeout", p.tcp_fin_timeout),
        ("UDP timeout", p.udp_timeout),
        ("ICMP timeout", p.icmp_timeout),
        ("General timeout", p.general_timeout),
        ("Maximum lifetime", p.maximum_lifetime),
        ("Expiry interval", p.expiry_interval),
    ];
    rows.iter()
        .map(|(label, secs)| format!("{label:>22}: {secs}s\n"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocols_database_first_entry_wins_and_comments_are_ignored() {
        let text = "# a comment\nip\t0\tIP\t# internet protocol\nicmp 1 ICMP\n\
                    xns-idp 22 XNS-IDP\nxns-idp-again 22\nbad line\nbig 300 BIG\n";
        let names = parse_protocols(text);
        assert_eq!(names.get(&0).map(String::as_str), Some("ip"));
        assert_eq!(names.get(&1).map(String::as_str), Some("icmp"));
        assert_eq!(names.get(&22).map(String::as_str), Some("xns-idp"));
        assert_eq!(names.len(), 3, "{names:?}");
    }

    #[test]
    fn common_protocols_have_a_name_without_the_database() {
        // Holds with and without /etc/protocols.
        assert_eq!(protocol_name(6), "tcp");
        assert_eq!(protocol_name(17), "udp");
        assert_eq!(protocol_name(1), "icmp");
    }
}
