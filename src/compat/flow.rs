// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2002 Damien Miller <djm@mindrot.org>
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The fixed flow table.

use crate::common::{ExpiryKey, Flow, FlowTrackParameters};
use crate::flow::{FlowBuildHasher, FlowKey, FlowLookupMode, flow_table_report, slot_count};
use std::collections::{BTreeMap, HashMap};

pub struct FlowTracker {
    pub flows: HashMap<FlowKey, Flow, FlowBuildHasher>,
    pub expiries: BTreeMap<ExpiryKey, std::sync::Arc<FlowKey>>,
    pub param: FlowTrackParameters,
    pub flow_lookup: FlowLookupMode,
    pub flow_slots: HashMap<u32, FlowKey, FlowBuildHasher>,
    pub nbuckets: u32,
}

impl FlowTracker {
    /// Original: `init_flowtrack()` in `flow.c`.
    pub fn new(max_flows: u32) -> Self {
        let param = FlowTrackParameters {
            max_flows,
            ..Default::default()
        };
        // Compute nbuckets as power of two >= max_flows
        let mut nbuckets = 1024u32;
        while nbuckets < max_flows && nbuckets < (1 << 24) {
            nbuckets <<= 1;
        }
        FlowTracker {
            flows: HashMap::default(),
            expiries: BTreeMap::new(),
            param,
            flow_lookup: FlowLookupMode::HashTree,
            flow_slots: HashMap::default(),
            nbuckets,
        }
    }

    /// Original: `flow_table_init()` in `flow.c`: the number of buckets (Rust needs no allocation).
    pub fn set_flow_lookup(&mut self, mode: FlowLookupMode) {
        self.flow_lookup = mode;
        self.param.flow_lookup = mode;
        self.nbuckets = slot_count(mode, self.param.max_flows);
    }

    /// Prints how the flow table is sized (debug mode, `-D`).
    pub fn flow_table_report(&self) {
        flow_table_report(self.flow_lookup, self.param.max_flows);
    }

    /// Original: `flow_table_usage()` in `flow.c`.
    pub fn table_usage(&self) -> (u32, u32) {
        if self.flow_lookup == FlowLookupMode::Hash {
            let used = self
                .flow_slots
                .values()
                .filter(|k| self.flows.contains_key(*k))
                .count() as u32;
            let maxdepth = if used > 0 { 1 } else { 0 };
            (used, maxdepth)
        } else if self.flow_lookup == FlowLookupMode::Tree {
            let used = self.flows.len() as u32;
            let maxdepth = used;
            (used, maxdepth)
        } else {
            // HashTree
            let mut counts = HashMap::new();
            for key in self.flows.keys() {
                let bucket = key.hash_index(self.nbuckets);
                *counts.entry(bucket).or_insert(0usize) += 1;
            }
            let used = counts.len() as u32;
            let maxdepth = counts.values().cloned().max().unwrap_or(0) as u32;
            (used, maxdepth)
        }
    }
}

impl AsMut<FlowTrackParameters> for FlowTracker {
    fn as_mut(&mut self) -> &mut FlowTrackParameters {
        &mut self.param
    }
}

impl AsRef<FlowTrackParameters> for FlowTracker {
    fn as_ref(&self) -> &FlowTrackParameters {
        &self.param
    }
}
