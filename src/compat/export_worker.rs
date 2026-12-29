// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The export thread (`-M`) of the fixed flow table.

use crate::common::{Flow, FlowTrackParameters, TimeVal};
#[cfg(feature = "softflowd_compat")]
use crate::exporter::export_common::send_idle_templates;
use crate::exporter::export_worker::Counters;
use crate::exporter::export_worker::QUEUE_BATCHES;
use crate::exporter::{Destination, NetflowTarget, SendParameter, send_flows};
use std::sync::atomic::Ordering;
use std::sync::mpsc::{RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::Duration;

/// The flows to send and the values of the parameters that change while the program runs and
/// that the export reads: the times are those of the moment of the expiry, as without `-M`.
struct Batch {
    flows: Vec<Flow>,
    ifidx: u16,
    verbose: bool,
    system_boot_time: TimeVal,
    last_packet_time: TimeVal,
}

enum Message {
    Batch(Batch),
    Stop,
}

pub struct ExportWorker {
    tx: SyncSender<Message>,
    handle: Mutex<Option<JoinHandle<()>>>,
    counters: Arc<Counters>,
}

impl ExportWorker {
    /// Starts the thread.  It owns `destinations`; `param` is the copy of the parameters that the
    /// export reads (the address of `-e`, the track level, ...).
    pub fn spawn(
        destinations: Vec<Destination>,
        version: u32,
        is_loadbalance: bool,
        param: &FlowTrackParameters,
    ) -> ExportWorker {
        let (tx, rx) = sync_channel::<Message>(QUEUE_BATCHES);
        let counters = Arc::new(Counters::default());
        let published = Arc::clone(&counters);
        let mut param = param.clone();
        let target = NetflowTarget {
            destinations,
            version,
            is_loadbalance,
        };
        let handle = std::thread::spawn(move || {
            // What the last batch had, for templates that are sent without flows.
            #[cfg(feature = "softflowd_compat")]
            let (mut ifidx, mut verbose) = (0, false);
            loop {
                match rx.recv_timeout(Duration::from_millis(200)) {
                    Ok(Message::Batch(batch)) => {
                        param.system_boot_time = batch.system_boot_time;
                        param.last_packet_time = batch.last_packet_time;
                        #[cfg(feature = "softflowd_compat")]
                        {
                            (ifidx, verbose) = (batch.ifidx, batch.verbose);
                        }
                        let flow_refs: Vec<&Flow> = batch.flows.iter().collect();
                        let sp = SendParameter {
                            flows: &flow_refs,
                            target: &target,
                            ifidx: batch.ifidx,
                            param: &mut param,
                            verbose: batch.verbose,
                        };
                        if send_flows(sp) <= 0 {
                            param.flows_dropped += batch.flows.len() as u64 * 2;
                        }
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        // NetFlow v1 and v5 have no Templates.
                        #[cfg(feature = "softflowd_compat")]
                        send_idle_templates(&target, &mut param, ifidx, verbose);
                    }
                    Ok(Message::Stop) | Err(RecvTimeoutError::Disconnected) => break,
                }
                published
                    .flows_exported
                    .store(param.flows_exported, Ordering::Relaxed);
                published
                    .flows_dropped
                    .store(param.flows_dropped, Ordering::Relaxed);
                published
                    .packets_sent
                    .store(param.packets_sent, Ordering::Relaxed);
                published
                    .records_sent
                    .store(param.records_sent, Ordering::Relaxed);
            }
        });
        ExportWorker {
            tx,
            handle: Mutex::new(Some(handle)),
            counters,
        }
    }

    /// Hands the flows over.  Returns false when the thread is gone; the flows are lost then.
    pub fn submit(
        &self,
        flows: Vec<Flow>,
        ifidx: u16,
        verbose: bool,
        param: &FlowTrackParameters,
    ) -> bool {
        let batch = Batch {
            flows,
            ifidx,
            verbose,
            system_boot_time: param.system_boot_time,
            last_packet_time: param.last_packet_time,
        };
        self.tx.send(Message::Batch(batch)).is_ok()
    }

    /// Writes the counters of the export into `param` (the thread is the only one that counts
    /// them, so they are set and not added).
    pub fn merge_counters(&self, param: &mut FlowTrackParameters) {
        param.flows_exported = self.counters.flows_exported.load(Ordering::Relaxed);
        param.flows_dropped = self.counters.flows_dropped.load(Ordering::Relaxed);
        param.packets_sent = self.counters.packets_sent.load(Ordering::Relaxed);
        param.records_sent = self.counters.records_sent.load(Ordering::Relaxed);
    }

    /// Waits until everything that was handed over is sent, and stops the thread.
    ///
    /// Original: `wait_for_export_threads()` in `sender.c`.
    pub fn finish(&self) {
        let handle = self.handle.lock().ok().and_then(|mut h| h.take());
        if let Some(handle) = handle {
            let _ = self.tx.send(Message::Stop);
            let _ = handle.join();
        }
    }
}

static WORKER: OnceLock<ExportWorker> = OnceLock::new();

/// Starts the export thread of the program (`-M`).  The destinations are moved out of `targets`:
/// from now on only the thread sends.  Call it after the fork of a daemon (a thread does not
/// survive a fork).
pub fn start(targets: &mut NetflowTarget, param: &FlowTrackParameters) {
    let destinations = std::mem::take(&mut targets.destinations);
    let worker = ExportWorker::spawn(destinations, targets.version, targets.is_loadbalance, param);
    let _ = WORKER.set(worker);
}

/// The export thread, when `-M` started it.
pub fn worker() -> Option<&'static ExportWorker> {
    WORKER.get()
}
