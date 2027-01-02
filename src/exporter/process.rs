// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The Exporting Processes of a Cache (RFC 6728 section 4.4).
//!
//! Each of them gets every record that expires, and has its own destinations, protocol version,
//! Template state, Sequence Numbers and source address.
//!
//! The first one is the encoder, the clock and the targets that the main loop has, so that a
//! Cache with one Exporting Process is exported as before.  The others are kept in [`Fanout`].

use crate::cache::layout::table::LayoutFlow;
use crate::cache::run::LayoutRunEncoder;
use crate::common::FlowTrackParameters;
use crate::exporter::export_common::{netflow9_load_sequence, netflow9_store_sequence};
use crate::exporter::layout::{LayoutClock, send_layout_flows, send_layout_reports};
use crate::exporter::report::SequenceCounters;
use crate::exporter::{NetflowTarget, swap_packets_sent};
use std::net::SocketAddr;

/// What the senders read and write in `FlowTrackParameters` and in the global counters, for one
/// Exporting Process.
#[derive(Clone, Debug)]
pub struct ExportState {
    flows_exported: u64,
    flows_dropped: u64,
    packets_sent: u64,
    records_sent: u64,
    ipfix_data_records: u64,
    ipfix_destination_records: Vec<u64>,
    /// The addresses of `sourceIPAddress` (`-e`).
    exporter_addrs: Vec<SocketAddr>,
    netflow9_sequence: u32,
    /// The packets so far, which choose the destination with `-l`.
    loadbalance_packets: u64,
}

impl ExportState {
    pub fn new(exporter_addrs: Vec<SocketAddr>) -> Self {
        ExportState {
            flows_exported: 0,
            flows_dropped: 0,
            packets_sent: 0,
            records_sent: 0,
            ipfix_data_records: 0,
            ipfix_destination_records: Vec::new(),
            exporter_addrs,
            netflow9_sequence: 1,
            loadbalance_packets: 0,
        }
    }

    /// Exchanges the state with the one in use; a second call exchanges them back.
    fn swap(&mut self, param: &mut FlowTrackParameters) {
        use std::mem::swap;
        swap(&mut self.flows_exported, &mut param.flows_exported);
        swap(&mut self.flows_dropped, &mut param.flows_dropped);
        swap(&mut self.packets_sent, &mut param.packets_sent);
        swap(&mut self.records_sent, &mut param.records_sent);
        swap(&mut self.ipfix_data_records, &mut param.ipfix_data_records);
        swap(
            &mut self.ipfix_destination_records,
            &mut param.ipfix_destination_records,
        );
        swap(&mut self.exporter_addrs, &mut param.exporter_addrs);
        let sequence = netflow9_load_sequence();
        netflow9_store_sequence(self.netflow9_sequence);
        self.netflow9_sequence = sequence;
        swap_packets_sent(&mut self.loadbalance_packets);
    }
}

/// An Exporting Process after the first one.
pub struct ExportingProcess {
    pub encoder: LayoutRunEncoder,
    pub targets: NetflowTarget,
    pub clock: LayoutClock,
    pub state: ExportState,
}

/// The Exporting Processes after the first one, and the state of the first one while there
/// are others.
#[derive(Default)]
pub struct Fanout {
    first: Option<ExportState>,
    others: Vec<ExportingProcess>,
}

/// Sends `flows` with one encoder; -1 when a message could not be sent.
fn send_with(
    encoder: &LayoutRunEncoder,
    clock: &mut LayoutClock,
    targets: &NetflowTarget,
    flows: &[&LayoutFlow],
    param: &mut FlowTrackParameters,
) -> i32 {
    match encoder {
        LayoutRunEncoder::Template(encoder) => {
            send_layout_flows(encoder, flows, targets, param, clock)
        }
        LayoutRunEncoder::Fixed(encoder) => encoder.build_and_send(flows, targets, param),
        LayoutRunEncoder::Ntopng(layout) => {
            crate::exporter::ntopng::send_layout_ntopng(flows, layout.as_ref(), targets, param)
        }
    }
}

/// Whether the Template of an Exporting Process is to be sent without data.
fn template_is_idle(encoder: &LayoutRunEncoder, clock: &LayoutClock) -> bool {
    matches!(encoder, LayoutRunEncoder::Template(_)) && clock.idle() && clock.timed_out()
}

impl Fanout {
    /// Adds an Exporting Process.  `first_addrs` are the source addresses of the first one.
    pub fn push(&mut self, first_addrs: &[SocketAddr], process: ExportingProcess) {
        self.isolate(first_addrs);
        self.others.push(process);
    }

    /// Keeps the state of the first Exporting Process here instead of in `param` and the
    /// global counters.
    pub fn isolate(&mut self, first_addrs: &[SocketAddr]) {
        self.first
            .get_or_insert_with(|| ExportState::new(first_addrs.to_vec()));
    }

    /// Sends `flows` to every Exporting Process.  The counters of `param` are then the sums
    /// over all of them.  Returns -1 when one of them could not send a message.
    pub fn send(
        &mut self,
        encoder: &LayoutRunEncoder,
        clock: &mut LayoutClock,
        targets: &NetflowTarget,
        flows: &[&LayoutFlow],
        param: &mut FlowTrackParameters,
    ) -> i32 {
        let Some(first) = &mut self.first else {
            return send_with(encoder, clock, targets, flows, param);
        };
        first.swap(param);
        let mut result = send_with(encoder, clock, targets, flows, param);
        first.swap(param);
        for process in &mut self.others {
            process.state.swap(param);
            let sent = send_with(
                &process.encoder,
                &mut process.clock,
                &process.targets,
                flows,
                param,
            );
            process.state.swap(param);
            result = result.min(sent);
        }
        self.sum(param);
        result
    }

    /// Sends the Templates that are old enough while there is no data (RFC 7011 section 8.4).
    pub fn send_idle_templates(
        &mut self,
        encoder: &LayoutRunEncoder,
        clock: &mut LayoutClock,
        targets: &NetflowTarget,
        param: &mut FlowTrackParameters,
    ) -> i32 {
        let mut result = 0;
        if template_is_idle(encoder, clock) {
            if let Some(first) = &mut self.first {
                first.swap(param);
            }
            result = send_with(encoder, clock, targets, &[], param);
            if let Some(first) = &mut self.first {
                first.swap(param);
            }
        }
        for process in &mut self.others {
            if template_is_idle(&process.encoder, &process.clock) {
                process.state.swap(param);
                let sent = send_with(
                    &process.encoder,
                    &mut process.clock,
                    &process.targets,
                    &[],
                    param,
                );
                process.state.swap(param);
                result = result.min(sent);
            }
        }
        if self.first.is_some() {
            self.sum(param);
        }
        result
    }

    /// Sends the periodic PSAMP Reports of every Exporting Process that has them (see
    /// `send_layout_reports()`).
    #[allow(clippy::too_many_arguments)]
    pub fn send_reports(
        &mut self,
        encoder: &LayoutRunEncoder,
        clock: &mut LayoutClock,
        targets: &NetflowTarget,
        counters: &dyn Fn() -> Vec<SequenceCounters>,
        force: bool,
        param: &mut FlowTrackParameters,
    ) -> i32 {
        let mut result = 0;
        if let LayoutRunEncoder::Template(encoder) = encoder {
            if let Some(first) = &mut self.first {
                first.swap(param);
            }
            result = send_layout_reports(encoder, counters, force, targets, param, clock);
            if let Some(first) = &mut self.first {
                first.swap(param);
            }
        }
        for process in &mut self.others {
            if let LayoutRunEncoder::Template(encoder) = &process.encoder {
                process.state.swap(param);
                let sent = send_layout_reports(
                    encoder,
                    counters,
                    force,
                    &process.targets,
                    param,
                    &mut process.clock,
                );
                process.state.swap(param);
                result = result.min(sent);
            }
        }
        if self.first.is_some() {
            self.sum(param);
        }
        result
    }

    fn sum(&self, param: &mut FlowTrackParameters) {
        let states = || {
            self.first
                .iter()
                .chain(self.others.iter().map(|process| &process.state))
        };
        param.flows_exported = states().map(|s| s.flows_exported).sum();
        param.flows_dropped = states().map(|s| s.flows_dropped).sum();
        param.packets_sent = states().map(|s| s.packets_sent).sum();
        param.records_sent = states().map(|s| s.records_sent).sum();
    }

    /// Changes the interface index of the other Exporting Processes.
    pub(crate) fn encoders_mut(&mut self) -> impl Iterator<Item = &mut LayoutRunEncoder> {
        self.others.iter_mut().map(|process| &mut process.encoder)
    }
}
