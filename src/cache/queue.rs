// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

use crate::common::ExpiryKey;
use crate::expire::ExpireMode;
use std::collections::BTreeMap;

/// A type-independent expiry queue for Cache Layout flows, structured similarly to
/// the expiry mechanism in `expire.rs`.
#[derive(Debug)]
pub struct ExpiryQueue<K> {
    tree: BTreeMap<ExpiryKey, K>,
}

impl<K> ExpiryQueue<K> {
    /// Creates a new empty `ExpiryQueue`.
    pub fn new() -> Self {
        ExpiryQueue {
            tree: BTreeMap::new(),
        }
    }

    /// Inserts a flow into the expiry queue with its `ExpiryKey`.
    pub fn insert(&mut self, key: ExpiryKey, value: K) {
        self.tree.insert(key, value);
    }

    /// Removes a flow by its `ExpiryKey`.
    pub fn remove(&mut self, key: &ExpiryKey) -> Option<K> {
        self.tree.remove(key)
    }

    /// Returns the number of entries in the queue.
    pub fn len(&self) -> usize {
        self.tree.len()
    }

    /// Returns `true` if the queue is empty.
    pub fn is_empty(&self) -> bool {
        self.tree.is_empty()
    }

    /// Computes the next expiry time, rounded by `expiry_interval`.
    pub fn next_expire(&self, expiry_interval: u32, now_sec: u32) -> u32 {
        if let Some((exp_key, _)) = self.tree.iter().next() {
            let expires_at = exp_key.expires_at;
            if expires_at == 0 {
                now_sec
            } else if expires_at <= now_sec {
                now_sec + expiry_interval
            } else {
                expires_at
            }
        } else {
            now_sec + expiry_interval
        }
    }

    /// Scans the queue for expired entries according to the `ExpireMode` and current time `now_sec`.
    pub fn scan_expired<F>(&mut self, mode: ExpireMode, now_sec: u32, mut visitor: F)
    where
        F: FnMut(ExpiryKey, K),
    {
        let force_all = mode == ExpireMode::All;
        let force_only = mode == ExpireMode::Forced;

        let is_expired = |exp_key: &ExpiryKey| {
            force_all || exp_key.expires_at == 0 || (!force_only && exp_key.expires_at <= now_sec)
        };

        let mut expired_keys = Vec::new();
        for exp_key in self.tree.keys() {
            if force_only && exp_key.expires_at != 0 {
                continue;
            }
            if is_expired(exp_key) {
                expired_keys.push(*exp_key);
            } else {
                break;
            }
        }

        for exp_key in expired_keys {
            if let Some(val) = self.tree.remove(&exp_key) {
                visitor(exp_key, val);
            }
        }
    }

    /// Forces expiry of the first `count` entries by setting their expiry time to 0.
    pub fn force_expire_first(&mut self, count: usize)
    where
        K: Clone,
    {
        let keys_to_force: Vec<ExpiryKey> = self.tree.keys().take(count).cloned().collect();
        for k in keys_to_force {
            if let Some(val) = self.tree.remove(&k) {
                let zero_key = ExpiryKey {
                    expires_at: 0,
                    flow_seq: k.flow_seq,
                };
                self.tree.insert(zero_key, val);
            }
        }
    }
}

impl<K> Default for ExpiryQueue<K> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_expiry_queue_differential() {
        let mut btree: BTreeMap<ExpiryKey, u32> = BTreeMap::new();
        let mut queue: ExpiryQueue<u32> = ExpiryQueue::new();

        for i in 0..100u64 {
            let exp_key = ExpiryKey {
                expires_at: (i % 10) as u32 * 5,
                flow_seq: i + 1,
            };
            btree.insert(exp_key, (i * 10) as u32);
            queue.insert(exp_key, (i * 10) as u32);
        }

        assert_eq!(btree.len(), queue.len());

        let now = 25u32;
        let mut btree_results = Vec::new();
        let mut queue_results = Vec::new();

        let mut expired_b = Vec::new();
        for k in btree.keys() {
            if k.expires_at <= now {
                expired_b.push(*k);
            } else {
                break;
            }
        }
        for k in expired_b {
            btree_results.push((k, btree.remove(&k).unwrap()));
        }

        queue.scan_expired(ExpireMode::Normal, now, |k, v| {
            queue_results.push((k, v));
        });

        assert_eq!(btree_results, queue_results);
        assert_eq!(btree.len(), queue.len());
    }
}
