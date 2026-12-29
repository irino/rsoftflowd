// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The queue of the expiry events of the flows of a Cache.
//!
//! It does not depend on the type of the flow.  The rules are those of `src/expire.rs`
//! (`scan_expiries()`, `force_expire()` and `next_expire()`), and the tests compare the two.

use std::collections::BTreeMap;

use crate::common::ExpiryKey;
use crate::expire::ExpireMode;

/// The expiry events, in the order of the expiry time and then of the flow sequence number.
#[derive(Debug)]
pub struct ExpiryQueue<K> {
    tree: BTreeMap<ExpiryKey, K>,
}

impl<K> ExpiryQueue<K> {
    pub fn new() -> Self {
        ExpiryQueue {
            tree: BTreeMap::new(),
        }
    }

    pub fn insert(&mut self, key: ExpiryKey, value: K) {
        self.tree.insert(key, value);
    }

    pub fn remove(&mut self, key: &ExpiryKey) -> Option<K> {
        self.tree.remove(key)
    }

    pub fn len(&self) -> usize {
        self.tree.len()
    }

    pub fn clear(&mut self) {
        self.tree.clear();
    }

    pub fn is_empty(&self) -> bool {
        self.tree.is_empty()
    }

    /// The event that is due first.
    pub fn first(&self) -> Option<(&ExpiryKey, &K)> {
        self.tree.iter().next()
    }

    /// Takes the event that is due first out of the queue, when it is expired at `now_sec` in
    /// `mode`: every event with `All`, an event with `expires_at` 0 (forced) with any mode, and
    /// with `Normal` an event whose time has passed.
    ///
    /// Original: `scan_expiries()` in `expire.rs`
    pub fn pop_expired(&mut self, mode: ExpireMode, now_sec: u32) -> Option<(ExpiryKey, K)> {
        let (key, _) = self.tree.iter().next()?;
        let expired = mode == ExpireMode::All
            || key.expires_at == 0
            || (mode != ExpireMode::Forced && key.expires_at < now_sec);
        if expired { self.tree.pop_first() } else { None }
    }

    /// Makes the first `count` events due at once (`expires_at` 0).  Returns, for each, the
    /// event that was there, the new event and the value, so that the owner of the flow can
    /// keep the event it holds in step.  Fewer events are moved when there are fewer.
    ///
    /// Original: `force_expire()` in `expire.rs`
    pub fn force_first(&mut self, count: usize) -> Vec<(ExpiryKey, ExpiryKey, K)>
    where
        K: Clone,
    {
        let moved: Vec<(ExpiryKey, K)> = self
            .tree
            .iter()
            .take(count)
            .map(|(key, value)| (*key, value.clone()))
            .collect();
        let mut result = Vec::with_capacity(moved.len());
        for (old, value) in moved {
            self.tree.remove(&old);
            let new = ExpiryKey {
                expires_at: 0,
                flow_seq: old.flow_seq,
            };
            self.tree.insert(new, value.clone());
            result.push((old, new, value));
        }
        result
    }

    /// The time in milliseconds until the first event is due, 0 when it is due now, `None`
    /// when the queue is empty.  The time is rounded up to `expiry_interval` seconds.
    ///
    /// Original: `next_expire()` in `expire.rs`
    pub fn next_expire(&self, now_sec: u32, expiry_interval: i32) -> Option<u64> {
        let (key, _) = self.tree.iter().next()?;
        let mut expires_at = key.expires_at;
        // Do not cluster urgent expiries
        if expires_at == 0 {
            return Some(0);
        }
        let interval = expiry_interval as u32;
        if interval > 1 {
            let fudge = expires_at % interval;
            if fudge > 0 {
                expires_at += interval - fudge;
            }
        }
        if expires_at < now_sec {
            return Some(0);
        }
        Some(999 + u64::from(expires_at - now_sec) * 1000)
    }
}

impl<K> Default for ExpiryQueue<K> {
    fn default() -> Self {
        Self::new()
    }
}

// These tests compare with the fixed flow table.
#[cfg(all(test, feature = "softflowd_compat"))]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::common::{
        ExpiryReason, FLOW_END_REASON_IDLE_TIMEOUT, Flow, FlowKey, FlowTracker, TimeVal,
    };
    use crate::exporter::NetflowTarget;

    const NOW: u32 = 1_000_000;

    /// The expiry times of the flows of the tests: several equal times, the forced ones
    /// (0), times in the past, at `NOW`, and in the future.
    fn times() -> Vec<u32> {
        let mut times = vec![0, 0, 3, NOW - 1, NOW, NOW, NOW + 1, NOW + 7, NOW + 600, 17];
        times.extend((0..20).map(|i| NOW - 5 + i));
        times
    }

    /// A tracker of the present path with one flow for each of `times()`, and the queue with
    /// the same events.
    fn both() -> (FlowTracker, ExpiryQueue<u64>) {
        let mut tracker = FlowTracker::new(8192);
        tracker.param.adjust_time = true;
        tracker.param.last_packet_time = TimeVal {
            tv_sec: i64::from(NOW),
            tv_usec: 0,
        };
        let mut queue = ExpiryQueue::new();
        for (index, expires_at) in times().into_iter().enumerate() {
            let flow_seq = index as u64 + 1;
            let address = std::net::IpAddr::from([10, 0, 0, 1]);
            let key = Arc::new(FlowKey {
                af: 2,
                protocol: 17,
                addr: [address, address],
                port: [1000 + index as u16, 53],
                vlanid: [0, 0],
                ethermac: [[0; 6]; 2],
                mpls_label_depth: 0,
                mpls_labels: [0; 10],
            });
            let expiry = ExpiryKey {
                expires_at,
                flow_seq,
            };
            let flow = Flow {
                flow_seq,
                flow_start: TimeVal::zero(),
                flow_last: TimeVal::zero(),
                // The export of the present path does not end with a flow without packets.
                octets: [64, 0],
                packets: [1, 0],
                tcp_flags: [0, 0],
                tos: [0, 0],
                ip6_flowlabel: [0, 0],
                src_mac: [0; 6],
                dst_mac: [0; 6],
                flow_end_reason: FLOW_END_REASON_IDLE_TIMEOUT,
                key: key.clone(),
                expiry_key: Some(expiry),
                expiry_reason: ExpiryReason::General,
            };
            tracker.flows.insert((*key).clone(), flow);
            tracker.expiries.insert(expiry, key);
            queue.insert(expiry, flow_seq);
        }
        (tracker, queue)
    }

    fn target() -> NetflowTarget {
        NetflowTarget {
            destinations: Vec::new(),
            version: 9,
            is_loadbalance: false,
        }
    }

    fn remaining(tracker: &FlowTracker) -> Vec<ExpiryKey> {
        tracker.expiries.keys().copied().collect()
    }

    fn queue_keys(queue: &ExpiryQueue<u64>) -> Vec<ExpiryKey> {
        queue.tree.keys().copied().collect()
    }

    #[test]
    fn the_scan_expires_what_the_present_scan_expires() {
        for mode in [ExpireMode::Normal, ExpireMode::All, ExpireMode::Forced] {
            let (mut tracker, mut queue) = both();
            let count = crate::expire::scan_expiries(&mut tracker, &target(), mode, 0);
            let mut popped = 0;
            while queue.pop_expired(mode, NOW).is_some() {
                popped += 1;
            }
            assert_eq!(popped, count, "{mode:?}");
            assert_eq!(queue_keys(&queue), remaining(&tracker), "{mode:?}");
        }
        // Normal: a time that is not past is not expired, as `expires_at < now`.
        let (_, mut queue) = both();
        let mut expired = Vec::new();
        while let Some((key, _)) = queue.pop_expired(ExpireMode::Normal, NOW) {
            expired.push(key.expires_at);
        }
        assert!(expired.iter().all(|&at| at < NOW));
        assert!(queue.first().is_some_and(|(key, _)| key.expires_at == NOW));
    }

    #[test]
    fn what_is_forced_is_what_the_present_code_forces() {
        for count in [0, 1, 5, 12, 100] {
            let (mut tracker, mut queue) = both();
            crate::expire::force_expire(&mut tracker, count);
            let moved = queue.force_first(count);
            assert_eq!(moved.len(), count.min(times().len()));
            assert_eq!(queue_keys(&queue), remaining(&tracker), "{count}");
            // Each result tells the old event, the new one and the value.
            for (old, new, flow_seq) in moved {
                assert_eq!(new.expires_at, 0);
                assert_eq!((old.flow_seq, new.flow_seq), (flow_seq, flow_seq));
            }
        }
    }

    #[test]
    fn the_next_expiry_is_what_the_present_code_says() {
        for interval in [0, 1, 2, 10, 60] {
            for now in [NOW - 100, NOW, NOW + 3, NOW + 1000] {
                let (mut tracker, mut queue) = both();
                tracker.param.expiry_interval = interval;
                tracker.param.last_packet_time.tv_sec = i64::from(now);
                assert_eq!(
                    queue.next_expire(now, interval),
                    crate::expire::next_expire(&tracker),
                    "interval {interval} now {now}"
                );
                // Without the forced events, whose time is 0.
                while queue.pop_expired(ExpireMode::Forced, now).is_some() {}
                while tracker
                    .expiries
                    .first_key_value()
                    .is_some_and(|(key, _)| key.expires_at == 0)
                {
                    tracker.expiries.pop_first();
                }
                assert_eq!(
                    queue.next_expire(now, interval),
                    crate::expire::next_expire(&tracker),
                    "interval {interval} now {now} without the forced"
                );
            }
        }
        let empty: ExpiryQueue<u64> = ExpiryQueue::new();
        assert_eq!(empty.next_expire(NOW, 10), None);
        assert!(empty.is_empty());
    }
}
