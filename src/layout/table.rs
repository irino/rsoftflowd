// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! Flow table and aggregation for Cache Layouts (`Uni` and `Bi`), including reduced-size
//! counter overflow checks and expiry management.

use crate::common::{ExpiryKey, ExpiryReason, FlowTrackParameters, TimeVal};
use crate::layout::compile::TableMode;
use crate::layout::queue::ExpiryQueue;
use std::collections::HashMap;

/// A flow tracked under a Cache Layout.
#[derive(Clone, Debug)]
pub struct LayoutFlow {
    pub flow_seq: u64,
    pub flow_start: TimeVal,
    pub flow_last: TimeVal,
    /// Counters for side 0 and side 1 (side 1 is 0 for Uni).
    pub octets: [u64; 2],
    pub packets: [u64; 2],
    pub tcp_flags: [u8; 2],
    pub initiator: u8, // 0 or 1 for Bi, 0 for Uni
    pub expiry_key: Option<ExpiryKey>,
    pub expiry_reason: ExpiryReason,
    pub flow_end_reason: u8,
}

/// A flow table for a Cache Layout, supporting `Uni` and `Bi` modes, aggregation,
/// counter overflow check, and `ExpiryQueue`.
#[derive(Debug)]
pub struct LayoutFlowTable {
    pub mode: TableMode,
    pub flows: HashMap<Vec<u8>, LayoutFlow>,
    pub expiries: ExpiryQueue<Vec<u8>>,
    pub next_flow_seq: u64,
}

impl LayoutFlowTable {
    /// Creates a new `LayoutFlowTable` for the given table mode (`Uni` or `Bi`).
    pub fn new(mode: TableMode) -> Self {
        LayoutFlowTable {
            mode,
            flows: HashMap::new(),
            expiries: ExpiryQueue::new(),
            next_flow_seq: 1,
        }
    }

    /// Checks if a counter exceeds the reduced-size encoding limit (`2^(8L-1)`),
    /// using `uint128` comparison to prevent overflow.
    pub fn check_counter_overflow(val: u64, field_len: usize) -> bool {
        if field_len == 0 || field_len >= 8 {
            return false;
        }
        let limit = 1u128 << (8 * field_len - 1);
        u128::from(val) > limit
    }

    /// Updates flow expiry and moves it in the expiry queue.
    pub fn update_expiry(&mut self, key: &[u8], param: &FlowTrackParameters, now_sec: u32) {
        if let Some(flow) = self.flows.get_mut(key) {
            let mut expires_at = now_sec + param.general_timeout as u32;
            let reason = ExpiryReason::General;

            if param.maximum_lifetime != 0
                && (flow.flow_last.tv_sec - flow.flow_start.tv_sec) as i32 > param.maximum_lifetime
            {
                expires_at = 0;
                let _ = reason;
            }

            let new_expiry = ExpiryKey {
                expires_at,
                flow_seq: flow.flow_seq,
            };

            if flow.expiry_key == Some(new_expiry) {
                return;
            }

            if let Some(old_expiry) = flow.expiry_key.take() {
                self.expiries.remove(&old_expiry);
            }
            flow.expiry_key = Some(new_expiry);
            self.expiries.insert(new_expiry, key.to_vec());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_counter_overflow_check() {
        assert!(!LayoutFlowTable::check_counter_overflow(
            (1u64 << 31) - 1,
            4
        ));
        assert!(LayoutFlowTable::check_counter_overflow((1u64 << 31) + 1, 4));
    }
}
