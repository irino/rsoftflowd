// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2002 Damien Miller <djm@mindrot.org>
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The export thread of `-M`: the flows that expire are handed to one thread that sends them.
//!
//! Original: `sender.c` (`send_threaded()`, `threaded_send()` and `wait_for_export_threads()`).
//!
//! C starts a detached thread for every export and copies each flow for it.  Here one thread
//! lives as long as the program and owns the sockets.  The flows that expire have already been
//! taken out of the flow table, so they are moved to the thread (`Vec<Flow>`) and not copied.
//! The batches are sent in the order in which they are handed over, so the datagrams are the
//! same as without `-M`.  The queue holds a few batches; when it is full the caller waits, as
//! it waits for a slow send without `-M`.
//!
//! The counters of the export are kept by the thread in its own copy of the parameters and are
//! published to the main thread with atomic stores once per batch.  There is no lock.
use crate::cache::layout::export::{LayoutClock, send_layout_flows};
use crate::cache::layout::run::LayoutRunEncoder;
use crate::cache::layout::table::LayoutFlow;
use crate::common::{Flow, FlowTrackParameters, TimeVal};
use crate::exporter::export_common::ipfix_idle_templates;
#[cfg(feature = "softflowd_compat")]
use crate::exporter::export_common::send_idle_templates;
use crate::exporter::{Destination, NetflowTarget, SendParameter, send_flows};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::Duration;

/// The number of batches that wait for the thread.
const QUEUE_BATCHES: usize = 16;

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

/// The counters that the thread publishes (it is the only one that writes them).
#[derive(Default)]
struct Counters {
    flows_exported: AtomicU64,
    flows_dropped: AtomicU64,
    packets_sent: AtomicU64,
    records_sent: AtomicU64,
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

/// Waits for the export thread and takes over its counters; nothing happens without `-M`.
pub fn finish(param: &mut FlowTrackParameters) {
    if let Some(worker) = WORKER.get() {
        worker.finish();
        worker.merge_counters(param);
    }
    if let Some(worker) = LAYOUT_WORKER.get() {
        worker.finish();
        worker.merge_counters(param);
    }
}

/// Takes over the counters of the export thread (see `ExportWorker::merge_counters()`); nothing
/// happens without `-M`.
pub fn merge_counters(param: &mut FlowTrackParameters) {
    if let Some(worker) = WORKER.get() {
        worker.merge_counters(param);
    }
    if let Some(worker) = LAYOUT_WORKER.get() {
        worker.merge_counters(param);
    }
}

struct LayoutBatch {
    flows: Vec<LayoutFlow>,
    system_boot_time: TimeVal,
    last_packet_time: TimeVal,
}

enum LayoutMessage {
    Batch(LayoutBatch),
    Stop,
}

pub struct LayoutExportWorker {
    tx: SyncSender<LayoutMessage>,
    handle: Mutex<Option<JoinHandle<()>>>,
    counters: Arc<Counters>,
}

impl LayoutExportWorker {
    pub fn spawn(
        encoder: &LayoutRunEncoder,
        destinations: Vec<Destination>,
        version: u32,
        is_loadbalance: bool,
        param: &FlowTrackParameters,
    ) -> LayoutExportWorker {
        let (tx, rx) = sync_channel::<LayoutMessage>(QUEUE_BATCHES);
        let counters = Arc::new(Counters::default());
        let published = Arc::clone(&counters);
        let mut param = param.clone();
        let target = NetflowTarget {
            destinations,
            version,
            is_loadbalance,
        };
        let encoder = encoder.clone();
        let mut clock = LayoutClock::new();
        let handle = std::thread::spawn(move || {
            loop {
                match rx.recv_timeout(Duration::from_millis(200)) {
                    Ok(LayoutMessage::Batch(batch)) => {
                        param.system_boot_time = batch.system_boot_time;
                        param.last_packet_time = batch.last_packet_time;
                        let flow_refs: Vec<&LayoutFlow> = batch.flows.iter().collect();
                        let res = match &encoder {
                            LayoutRunEncoder::Template(enc) => {
                                send_layout_flows(enc, &flow_refs, &target, &mut param, &mut clock)
                            }
                            LayoutRunEncoder::Fixed(enc) => {
                                enc.build_and_send(&flow_refs, &target, &mut param)
                            }
                            #[cfg(feature = "ntopng")]
                            LayoutRunEncoder::Ntopng => {
                                crate::exporter::ntopng::send_layout_ntopng(
                                    &flow_refs, &target, &mut param,
                                )
                            }
                        };
                        if res < 0 {
                            param.flows_dropped += batch.flows.len() as u64 * 2;
                        }
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        if let LayoutRunEncoder::Template(enc) = &encoder
                            && ipfix_idle_templates()
                            && clock.timed_out()
                        {
                            let _ = send_layout_flows(enc, &[], &target, &mut param, &mut clock);
                        }
                    }
                    Ok(LayoutMessage::Stop) | Err(RecvTimeoutError::Disconnected) => break,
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
        LayoutExportWorker {
            tx,
            handle: Mutex::new(Some(handle)),
            counters,
        }
    }

    pub fn submit(&self, flows: Vec<LayoutFlow>, param: &FlowTrackParameters) -> bool {
        let batch = LayoutBatch {
            flows,
            system_boot_time: param.system_boot_time,
            last_packet_time: param.last_packet_time,
        };
        self.tx.send(LayoutMessage::Batch(batch)).is_ok()
    }

    pub fn merge_counters(&self, param: &mut FlowTrackParameters) {
        param.flows_exported = self.counters.flows_exported.load(Ordering::Relaxed);
        param.flows_dropped = self.counters.flows_dropped.load(Ordering::Relaxed);
        param.packets_sent = self.counters.packets_sent.load(Ordering::Relaxed);
        param.records_sent = self.counters.records_sent.load(Ordering::Relaxed);
    }

    pub fn finish(&self) {
        let handle = self.handle.lock().ok().and_then(|mut h| h.take());
        if let Some(handle) = handle {
            let _ = self.tx.send(LayoutMessage::Stop);
            let _ = handle.join();
        }
    }
}

static LAYOUT_WORKER: OnceLock<LayoutExportWorker> = OnceLock::new();

pub fn start_layout(
    layout: &crate::cache::layout::run::LayoutRun,
    targets: &mut NetflowTarget,
    param: &FlowTrackParameters,
) {
    let destinations = std::mem::take(&mut targets.destinations);
    let worker = LayoutExportWorker::spawn(
        &layout.encoder,
        destinations,
        targets.version,
        targets.is_loadbalance,
        param,
    );
    let _ = LAYOUT_WORKER.set(worker);
}

pub fn layout_worker() -> Option<&'static LayoutExportWorker> {
    LAYOUT_WORKER.get()
}
