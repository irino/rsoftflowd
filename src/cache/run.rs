// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! A Cache Layout as the main loop runs it: the flow table, the encoder of its Template and Data
//! Records, and the Template clock.
//!
//! It does what the functions of `expire.rs` and `stats.rs` do for the flows of the command
//! line: counting a packet, taking the expired flows out, counting them in the statistics of
//! `FlowTrackParameters`, and exporting them.

use crate::cache::layout::compile::Layout;
use crate::cache::layout::preset::{PresetOptions, preset_layout};
use crate::cache::layout::table::{Endpoints, LayoutFlow, LayoutFlowTable, Outcome, current_sec};
use crate::common::{ExpiryReason, FlowTrackParameters};
use crate::expire::ExpireMode;
use crate::exporter::NetflowTarget;
use crate::exporter::fixed::FixedEncoder;
use crate::exporter::layout::preset_encoder;
use crate::exporter::layout::{LayoutClock, LayoutEncoder, TemplateIds, TemplateSettings};
use crate::exporter::process::{ExportingProcess, Fanout};
use crate::flow::FlowLookupMode;
use crate::format::{FlowText, format_flow_fields};
use crate::packet_parser::ParsedPacket;

/// The first Template ID of the data of a Layout of a configuration file.  RFC 7011 keeps the IDs
/// below 256 for the Sets.  The Options Template starts at 256 (there is no leaf for it), and the
/// Templates of the data at 512; a Layout has up to four (IPv4, ICMP, IPv6, ICMPv6).  Without
/// `--config` the Preset keeps the IDs of softflowd: 1024, 1025, 2048 and 2049, and 256 for the
/// Options Template.
const TEMPLATE_ID: u16 = 512;

/// The encoder of a [`LayoutRun`]: either a Template encoder (v9 / IPFIX) or a fixed encoder (v1 / v5).
#[derive(Clone, Debug)]
pub enum LayoutRunEncoder {
    Template(LayoutEncoder),
    Fixed(FixedEncoder),
    /// ntopng TLV over ZeroMQ.
    /// With the Layout of the configuration file, whose fields are the items of a record;
    /// none for the preset, whose flows keep their endpoints.
    Ntopng(Option<Layout>),
}

/// The numbers that the text of the statistics shows for a Layout.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LayoutSummary {
    pub active_flows: usize,
    pub not_matching: u64,
    pub too_large: u64,
    pub not_created: u64,
}

pub struct LayoutRun {
    pub table: LayoutFlowTable,
    /// The encoder of the first Exporting Process.
    pub encoder: LayoutRunEncoder,
    pub(crate) clock: LayoutClock,
    /// The other Exporting Processes.
    pub(crate) fanout: Fanout,
    /// The Cache has no Exporting Process.
    discard: bool,
}

impl LayoutRun {
    /// The preset Layout with the ntopng export.  It has the fields of the preset of IPFIX.
    pub fn ntopng(options: &PresetOptions) -> Result<Self, String> {
        let options = PresetOptions {
            version: 10,
            bi_flag: false,
            time_format: 0,
            ..*options
        };
        let layout = preset_layout(&options).map_err(|errs| errs.join("; "))?;
        Ok(LayoutRun {
            table: LayoutFlowTable::new(&layout),
            encoder: LayoutRunEncoder::Ntopng(None),
            clock: LayoutClock::new(),
            fanout: Fanout::default(),
            discard: false,
        })
    }

    /// A configured Layout with the ntopng export.
    pub fn new_ntopng(layout: &Layout) -> Self {
        LayoutRun {
            table: LayoutFlowTable::new(layout),
            encoder: LayoutRunEncoder::Ntopng(Some(layout.clone())),
            clock: LayoutClock::new(),
            fanout: Fanout::default(),
            discard: false,
        }
    }

    pub fn preset(options: &PresetOptions) -> Result<Self, String> {
        if options.version == 1 || options.version == 5 {
            let layout = preset_layout(options).map_err(|errs| errs.join("; "))?;
            let fixed = FixedEncoder::preset(options.version, options.if_index);
            return Ok(LayoutRun {
                table: LayoutFlowTable::new(&layout),
                encoder: LayoutRunEncoder::Fixed(fixed),
                clock: LayoutClock::new(),
                fanout: Fanout::default(),
                discard: false,
            });
        }
        let (layout, encoder) = preset_encoder(options)?;
        Ok(LayoutRun {
            table: LayoutFlowTable::new(&layout),
            encoder: LayoutRunEncoder::Template(encoder),
            clock: LayoutClock::new(),
            fanout: Fanout::default(),
            discard: false,
        })
    }

    /// `version` is the NetFlow or IPFIX version of the export (1, 5, 9, 10).  `split` is
    /// `splitSharedInformationElements` of the Exporting Process.
    pub fn new(layout: &Layout, version: u16, split: bool) -> Result<Self, String> {
        let encoder = Self::encoder(layout, version, split)?;
        let mut run = LayoutRun {
            table: LayoutFlowTable::new(layout),
            encoder,
            clock: LayoutClock::new(),
            fanout: Fanout::default(),
            discard: false,
        };
        if matches!(run.encoder, LayoutRunEncoder::Fixed(_)) {
            run.cap_fixed_counters(layout);
        }
        Ok(run)
    }

    /// The encoder of a configured Layout for the NetFlow or IPFIX `version`.
    pub fn encoder(layout: &Layout, version: u16, split: bool) -> Result<LayoutRunEncoder, String> {
        Ok(if version == 1 || version == 5 {
            LayoutRunEncoder::Fixed(FixedEncoder::new(layout, version, 0))
        } else {
            LayoutRunEncoder::Template(LayoutEncoder::new(
                layout,
                TemplateIds::consecutive(TEMPLATE_ID),
                version,
                split,
            )?)
        })
    }

    /// The counters of NetFlow v1 / v5 have 4 octets.
    fn cap_fixed_counters(&mut self, layout: &Layout) {
        self.table
            .cap_counters(u64::from(u32::MAX), layout.counter_watermark);
    }

    /// Adds another Exporting Process of the Cache; `first_addrs` are the source addresses of
    /// the first one.  With NetFlow v1 / v5 the flows expire before their counters are over
    /// 4 octets, for all Exporting Processes.
    pub fn add_exporting_process(
        &mut self,
        layout: &Layout,
        first_addrs: &[std::net::SocketAddr],
        process: ExportingProcess,
    ) {
        if matches!(process.encoder, LayoutRunEncoder::Fixed(_)) {
            self.cap_fixed_counters(layout);
        }
        self.fanout.push(first_addrs, process);
    }

    /// The Cache has no Exporting Process: its flows expire and are counted only.
    pub fn set_discard(&mut self) {
        self.discard = true;
    }

    /// Gives the first Exporting Process its own settings, for a Cache after the first one:
    /// the settings of the whole program are those of the first Cache.
    pub fn set_first_settings(&mut self, settings: TemplateSettings, max_payload: usize) {
        self.clock = LayoutClock::with_settings(settings);
        if let LayoutRunEncoder::Template(encoder) = &mut self.encoder {
            encoder.max_payload = Some(max_payload);
        }
    }

    /// Keeps the Sequence Numbers and counters of the first Exporting Process apart, which is
    /// needed when there are other Caches.  `addrs` are its source addresses.
    pub fn isolate_exporter_state(&mut self, addrs: &[std::net::SocketAddr]) {
        self.fanout.isolate(addrs);
    }

    /// The size of the datagrams of NetFlow v1 / v5: `maxPacketSize` and
    /// `--max-l4-payload-size`.
    pub fn set_packet_limits(&mut self, max_packet_size: Option<u16>, max_l4: Option<usize>) {
        if let LayoutRunEncoder::Fixed(encoder) = &mut self.encoder {
            encoder.max_packet_size = max_packet_size;
            encoder.max_l4_payload = max_l4;
        }
    }

    /// Sets the Report Interpretation of the Packet Reports of the Exporting Processes, in
    /// their order.
    pub fn set_reports(&mut self, reports: Vec<crate::exporter::report::Report>) {
        let encoders = std::iter::once(&mut self.encoder).chain(self.fanout.encoders_mut());
        for (encoder, report) in encoders.zip(reports) {
            if let LayoutRunEncoder::Template(encoder) = encoder
                && encoder.version == 10
            {
                encoder.report = Some(Box::new(report));
            }
        }
    }

    /// Sends the periodic PSAMP Reports that are due, and with `force` the statistics.
    pub fn send_reports(
        &mut self,
        counters: &dyn Fn() -> Vec<crate::exporter::report::SequenceCounters>,
        force: bool,
        targets: &NetflowTarget,
        param: &mut FlowTrackParameters,
    ) {
        if !self.discard
            && self.fanout.send_reports(
                &self.encoder,
                &mut self.clock,
                targets,
                counters,
                force,
                param,
            ) < 0
        {
            log::error!("Unable to send the PSAMP Reports");
        }
    }

    /// `--flow-lookup`, or `flowLookup` of the Cache.
    pub fn set_flow_lookup(&mut self, mode: FlowLookupMode) {
        self.table.set_flow_lookup(mode);
    }

    /// Sets the interface index for `ingressInterface` (10) and `egressInterface` (14).
    pub fn set_if_index(&mut self, if_index: u16) {
        for encoder in std::iter::once(&mut self.encoder).chain(self.fanout.encoders_mut()) {
            match encoder {
                LayoutRunEncoder::Template(encoder) => encoder.if_index = u32::from(if_index),
                LayoutRunEncoder::Fixed(encoder) => encoder.if_index = u32::from(if_index),
                LayoutRunEncoder::Ntopng(_) => {}
            }
        }
    }

    pub fn summary(&self) -> LayoutSummary {
        LayoutSummary {
            active_flows: self.table.flows.len() + self.table.pending.len(),
            not_matching: self.table.stats.not_matching,
            too_large: self.table.stats.too_large,
            not_created: self.table.stats.not_created,
        }
    }

    /// Counts a packet that the main loop has parsed and counted as processed.
    ///
    /// Original: `process_valid_parsed_packet()` in `capture.rs`
    pub fn count(&mut self, packet: &ParsedPacket, param: &mut FlowTrackParameters) -> Outcome {
        if packet.is_frag {
            param.frag_packets += 1;
        }
        // As the present path: the octets are counted from the end of the data link header, so
        // the MPLS label stack is in them unless `--mpls-octets=exclude`.
        let octets = if param.include_mpls_octets {
            packet.length.saturating_add(packet.mpls_size)
        } else {
            packet.length
        };
        self.table.process(packet, octets, param)
    }

    /// The frame of the packet that is parsed and counted next, for the Packet Reports.
    pub fn set_frame(&mut self, linktype: i32, frame: &[u8], length: u32) {
        if self.table.needs_frame() {
            self.table.set_frame(linktype, frame, length);
        }
    }

    /// Takes the expired flows out, counts them and exports them.  Returns how many.
    ///
    /// Original: `scan_expiries()` in `expire.rs`
    pub fn expire(
        &mut self,
        mode: ExpireMode,
        targets: &NetflowTarget,
        param: &mut FlowTrackParameters,
    ) -> usize {
        let flows = self.table.scan(mode, current_sec(param), param);
        let count = self.finish(flows, targets, param);
        crate::expire::check_boot_time_reinit(param);
        count
    }

    /// As `expire()`, and the oldest flows over `maxFlows` leave too.
    ///
    /// Original: `expire_over_limit()` in `expire.rs`
    pub fn expire_over_limit(
        &mut self,
        mode: ExpireMode,
        targets: &NetflowTarget,
        param: &mut FlowTrackParameters,
    ) -> usize {
        let mut total = 0;
        loop {
            let (flows, again) = self.table.scan_over_limit(mode, current_sec(param), param);
            if !flows.is_empty() {
                total += self.finish(flows, targets, param);
            }
            crate::expire::check_boot_time_reinit(param);
            if !again {
                return total;
            }
        }
    }

    /// Sends the Template alone when it is old enough (RFC 7011 section 8.4).
    pub fn send_idle_template(&mut self, targets: &NetflowTarget, param: &mut FlowTrackParameters) {
        if self
            .fanout
            .send_idle_templates(&self.encoder, &mut self.clock, targets, param)
            < 0
        {
            log::error!("Unable to send templates");
        }
    }

    /// Whether a flow is due now.
    ///
    /// Original: `next_expire_is_now()` in `expire.rs`
    pub fn due(&self, param: &FlowTrackParameters) -> bool {
        self.next_expire(param) == Some(0)
    }

    /// The milliseconds until the first flow is due.
    pub fn next_expire(&self, param: &FlowTrackParameters) -> Option<u64> {
        self.table.next_expire(current_sec(param), param)
    }

    fn finish(
        &mut self,
        flows: Vec<LayoutFlow>,
        targets: &NetflowTarget,
        param: &mut FlowTrackParameters,
    ) -> usize {
        if flows.is_empty() {
            return 0;
        }
        for flow in &flows {
            let protocol = self.table.protocol_of(flow);
            update_statistics(param, flow, protocol);
        }
        let len = flows.len();
        if self.discard {
            return len;
        }
        if let Some(layout_worker) = crate::exporter::export_worker::layout_worker() {
            layout_worker.submit(flows, param);
        } else {
            let refs: Vec<&LayoutFlow> = flows.iter().collect();
            let res = self
                .fanout
                .send(&self.encoder, &mut self.clock, targets, &refs, param);
            if res < 0 {
                log::error!("Failed to export {} flows", len);
            }
        }
        len
    }

    /// The flows in the order of their expiry events, for the control socket.
    pub fn dump(&self) -> String {
        let mut flows: Vec<&LayoutFlow> = self
            .table
            .flows
            .values()
            .chain(self.table.pending.iter())
            .collect();
        flows.sort_by_key(|f| (f.expiry_key.map(|k| (k.expires_at, k.flow_seq)), f.flow_seq));
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let mut out = String::new();
        for f in flows {
            if let Some(ends) = &f.endpoints {
                dump_preset_flow(&mut out, f, ends, now);
                continue;
            }
            let key: String = f.key.iter().map(|b| format!("{b:02x}")).collect();
            out.push_str(&format!(
                "ACTIVE seq:{} start:{}.{:06} last:{}.{:06} octets:{}/{} packets:{}/{} key:{}\n",
                f.flow_seq,
                f.flow_start.tv_sec,
                f.flow_start.tv_usec,
                f.flow_last.tv_sec,
                f.flow_last.tv_usec,
                f.octets[0],
                f.octets[1],
                f.packets[0],
                f.packets[1],
                key
            ));
            if let Some(k) = f.expiry_key {
                out.push_str(&format!(
                    "EXPIRY EVENT for flow {} at {}{}\n\n",
                    f.flow_seq,
                    k.expires_at,
                    if k.expires_at == 0 { " (FORCED)" } else { "" }
                ));
            }
        }
        out
    }
}

/// A flow of the preset, as `render_dump_flows()` writes a flow of the fixed flow table.
fn dump_preset_flow(out: &mut String, f: &LayoutFlow, ends: &Endpoints, now: i64) {
    let text = format_flow_fields(&FlowText {
        flow_seq: f.flow_seq,
        key: &ends.key,
        octets: f.octets.map(u128::from),
        packets: f.packets.map(u128::from),
        start: f.flow_start,
        last: f.flow_last,
        tcp_flags: f.tcp_flags,
        flow_label: ends.flow_label,
    });
    out.push_str(&format!("ACTIVE {text}\n"));
    if let Some(k) = f.expiry_key {
        let expires_in = k.expires_at as i64 - now;
        if expires_in < 0 {
            let forced = if k.expires_at == 0 { " (FORCED)" } else { "" };
            out.push_str(&format!(
                "EXPIRY EVENT for flow {} now{forced}\n",
                f.flow_seq
            ));
        } else {
            out.push_str(&format!(
                "EXPIRY EVENT for flow {} in {expires_in} seconds\n",
                f.flow_seq
            ));
        }
        out.push('\n');
    }
}

/// Counts an expired flow in the statistics, as `update_statistics()` does.  The statistics by
/// protocol are made only when protocolIdentifier is a key field.
///
/// Original: `update_statistics()` in `stats.rs`
pub fn update_statistics(param: &mut FlowTrackParameters, flow: &LayoutFlow, protocol: Option<u8>) {
    param.flows_expired += 1;
    let duration = ((flow.flow_last.tv_sec - flow.flow_start.tv_sec) as f64
        + (flow.flow_last.tv_usec - flow.flow_start.tv_usec) as f64 / 1_000_000.0)
        .max(0.0);
    let n = param.flows_expired as f64;
    param.duration.update(duration, n);
    let octets = (u128::from(flow.octets[0]) + u128::from(flow.octets[1])) as f64;
    param.octets.update(octets, n);
    let packets = (u128::from(flow.packets[0]) + u128::from(flow.packets[1])) as f64;
    param.packets.update(packets, n);
    if let Some(protocol) = protocol {
        let i = usize::from(protocol);
        param.flows_pp[i] += 1;
        let n = param.flows_pp[i] as f64;
        param.duration_pp[i].update(duration, n);
        param.octets_pp[i] += octets as u64;
        param.packets_pp[i] += packets as u64;
    }
    match flow.expiry_reason {
        ExpiryReason::General => param.expired_general += 1,
        ExpiryReason::Tcp => param.expired_tcp += 1,
        ExpiryReason::TcpRst => param.expired_tcp_rst += 1,
        ExpiryReason::TcpFin => param.expired_tcp_fin += 1,
        ExpiryReason::Udp => param.expired_udp += 1,
        ExpiryReason::Icmp => param.expired_icmp += 1,
        ExpiryReason::MaxLife => param.expired_maxlife += 1,
        ExpiryReason::OverBytes => param.expired_overbytes += 1,
        ExpiryReason::Overflows => {
            param.expired_maxflows += 1;
            param.flows_force_expired += 1;
        }
        ExpiryReason::Flush => param.expired_flush += 1,
        ExpiryReason::Collision => param.expired_collision += 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::layout::compile::compile_cache;
    use crate::common::TimeVal;
    use crate::config::generated::IpfixCache;
    use crate::exporter::{Destination, ExportSocket};
    use std::net::UdpSocket;

    fn layout(fields: &str) -> Layout {
        let text = format!(
            r#"{{"name": "C", "timeoutCache": {{"cacheLayout": {{"direction": "unidirectional", "cacheField": [{fields}]}}}}}}"#
        );
        let cache: IpfixCache = serde_json::from_str(&text).unwrap();
        compile_cache(&cache).unwrap().unwrap()
    }

    const WITH_PROTOCOL: &str = r#"
        {"name": "p", "ieName": "protocolIdentifier", "isFlowKey": [null]},
        {"name": "o", "ieName": "octetDeltaCount"}"#;
    const WITHOUT_PROTOCOL: &str = r#"
        {"name": "s", "ieName": "sourceIPv4Address", "isFlowKey": [null]},
        {"name": "o", "ieName": "octetDeltaCount"}"#;

    fn udp_packet(secs: i64) -> ParsedPacket {
        ParsedPacket {
            af: 2,
            protocol: 17,
            src_ip: "10.0.0.1".parse().unwrap(),
            dst_ip: "10.0.0.2".parse().unwrap(),
            length: 100,
            mpls_size: 8,
            timestamp: TimeVal {
                tv_sec: secs,
                tv_usec: 0,
            },
            ..Default::default()
        }
    }

    fn target() -> (NetflowTarget, UdpSocket) {
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.connect(receiver.local_addr().unwrap()).unwrap();
        let target = NetflowTarget {
            destinations: vec![Destination {
                socket: ExportSocket::Udp(sender),
                arg: receiver.local_addr().unwrap().to_string(),
            }],
            version: 10,
            is_loadbalance: false,
        };
        (target, receiver)
    }

    #[test]
    fn the_expired_flows_are_counted_and_exported_and_the_table_is_emptied() {
        let mut run = LayoutRun::new(&layout(WITH_PROTOCOL), 10, false).unwrap();
        let mut param = FlowTrackParameters {
            max_flows: 100,
            ..Default::default()
        };
        assert_eq!(run.count(&udp_packet(1000), &mut param), Outcome::Counted);
        assert_eq!(run.summary().active_flows, 1);
        let (target, receiver) = target();
        assert_eq!(run.expire(ExpireMode::All, &target, &mut param), 1);
        assert_eq!(run.summary().active_flows, 0);
        assert_eq!(param.flows_expired, 1);
        assert_eq!(param.expired_flush, 1);
        assert_eq!(param.flows_exported, 1);
        let mut buf = [0u8; 1500];
        let (len, _) = receiver.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..2], [0, 10]);
        // The octets are those of the packet and the MPLS label stack (as the present path).
        assert_eq!(
            // The record is 9 octets, and the Data Set is padded by 3 to a multiple of 4.
            u64::from_be_bytes(buf[len - 11..len - 3].try_into().unwrap()),
            108
        );
    }

    #[test]
    fn the_statistics_by_protocol_need_protocolidentifier_as_a_key() {
        let mut param = FlowTrackParameters::default();
        for (fields, counted) in [(WITH_PROTOCOL, true), (WITHOUT_PROTOCOL, false)] {
            let mut run = LayoutRun::new(&layout(fields), 10, false).unwrap();
            run.count(&udp_packet(1000), &mut param);
            let (target, _receiver) = target();
            run.expire(ExpireMode::All, &target, &mut param);
            assert_eq!(param.packets_pp[17] > 0, counted);
            param = FlowTrackParameters::default();
        }
    }

    #[test]
    fn every_exporting_process_gets_the_records_with_its_own_sequence_numbers() {
        use crate::exporter::process::{ExportState, ExportingProcess};

        let layout = layout(WITH_PROTOCOL);
        let mut run = LayoutRun::new(&layout, 10, false).unwrap();
        let (first, ipfix) = target();
        let mut receivers = vec![ipfix];
        for version in [9u16, 10] {
            let (mut targets, receiver) = target();
            targets.version = u32::from(version);
            receivers.push(receiver);
            run.add_exporting_process(
                &layout,
                &[],
                ExportingProcess {
                    encoder: LayoutRun::encoder(&layout, version, false).unwrap(),
                    targets,
                    clock: LayoutClock::new(),
                    state: ExportState::new(Vec::new()),
                },
            );
        }
        let mut param = FlowTrackParameters {
            max_flows: 100,
            ..Default::default()
        };
        // (version, Sequence Number) of the message of each receiver.
        let mut sequences = Vec::new();
        let mut buf = [0u8; 1500];
        for secs in [1000, 2000] {
            run.count(&udp_packet(secs), &mut param);
            run.expire(ExpireMode::All, &first, &mut param);
            for receiver in &receivers {
                receiver.recv_from(&mut buf).unwrap();
                let version = u16::from_be_bytes([buf[0], buf[1]]);
                let at = if version == 9 { 12 } else { 8 };
                sequences.push((
                    version,
                    u32::from_be_bytes(buf[at..at + 4].try_into().unwrap()),
                ));
            }
        }
        // IPFIX counts the Data Records (with the Options Data Record of the first message),
        // NetFlow v9 the messages.
        assert_eq!(
            sequences,
            [(10, 0), (9, 1), (10, 0), (10, 2), (9, 2), (10, 2)]
        );
        // The counters are the sums, and the flows are counted as expired once.
        assert_eq!(param.flows_exported, 6);
        assert_eq!(param.packets_sent, 6);
        assert_eq!(param.flows_expired, 2);
    }

    #[test]
    fn dump_and_clear_show_and_delete_the_flows() {
        let mut run = LayoutRun::new(&layout(WITH_PROTOCOL), 10, false).unwrap();
        let mut param = FlowTrackParameters::default();
        run.count(&udp_packet(1000), &mut param);
        assert!(run.dump().starts_with("ACTIVE seq:1 "), "{}", run.dump());
        run.table.clear();
        assert_eq!(run.dump(), "");
        assert_eq!(run.summary(), LayoutSummary::default());
    }
}
