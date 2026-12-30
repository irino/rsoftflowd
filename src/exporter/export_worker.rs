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
use crate::common::{FlowTrackParameters, TimeVal};
#[cfg(feature = "softflowd_compat")]
pub use crate::compat::export_worker::{ExportWorker, start, worker};
use crate::exporter::export_common::ipfix_idle_templates;
use crate::exporter::{Destination, NetflowTarget};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::Duration;

/// The number of batches that wait for the thread.
pub(crate) const QUEUE_BATCHES: usize = 16;

/// Waits for the export thread and takes over its counters; nothing happens without `-M`.
pub fn finish(param: &mut FlowTrackParameters) {
    #[cfg(feature = "softflowd_compat")]
    if let Some(worker) = worker() {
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
    #[cfg(feature = "softflowd_compat")]
    if let Some(worker) = worker() {
        worker.merge_counters(param);
    }
    if let Some(worker) = LAYOUT_WORKER.get() {
        worker.merge_counters(param);
    }
}

/// The counters that the thread publishes (it is the only one that writes them).
#[derive(Default)]
pub(crate) struct Counters {
    pub(crate) flows_exported: AtomicU64,
    pub(crate) flows_dropped: AtomicU64,
    pub(crate) packets_sent: AtomicU64,
    pub(crate) records_sent: AtomicU64,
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
                            LayoutRunEncoder::Ntopng(layout) => {
                                crate::exporter::ntopng::send_layout_ntopng(
                                    &flow_refs,
                                    layout.as_ref(),
                                    &target,
                                    &mut param,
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
