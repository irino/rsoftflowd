// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The directional Key Fields: the Information Elements of the source and of the destination
//! of a packet, which have the reverse values in the other direction of a Biflow (RFC 5103).

/// What a pair is made of.  The order is the one in which the two sides of a Biflow are
/// compared: the first pair whose values differ decides which side is side 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PairClass {
    Address,
    Port,
    Mac,
}

/// A source Information Element and the destination one that goes with it.
#[derive(Debug, PartialEq, Eq)]
pub struct Pair {
    pub source: u16,
    pub destination: u16,
    pub class: PairClass,
}

/// All the pairs.
pub const PAIRS: [Pair; 6] = [
    Pair {
        source: 8,
        destination: 12,
        class: PairClass::Address,
    },
    Pair {
        source: 27,
        destination: 28,
        class: PairClass::Address,
    },
    Pair {
        source: 7,
        destination: 11,
        class: PairClass::Port,
    },
    Pair {
        source: 180,
        destination: 181,
        class: PairClass::Port,
    },
    Pair {
        source: 182,
        destination: 183,
        class: PairClass::Port,
    },
    Pair {
        source: 56,
        destination: 57,
        class: PairClass::Mac,
    },
];

/// The pair that the Information Element `id` belongs to, from either side.
pub fn pair_of(id: u16) -> Option<&'static Pair> {
    PAIRS
        .iter()
        .find(|pair| pair.source == id || pair.destination == id)
}

/// The Information Element on the other side of the pair of `id`.
pub fn counterpart(id: u16) -> Option<u16> {
    pair_of(id).map(|pair| {
        if pair.source == id {
            pair.destination
        } else {
            pair.source
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_counterpart_of_the_counterpart_is_the_element_itself() {
        for pair in &PAIRS {
            assert_eq!(counterpart(pair.source), Some(pair.destination));
            assert_eq!(counterpart(pair.destination), Some(pair.source));
        }
        assert_eq!(counterpart(4), None);
        assert_eq!(counterpart(58), None);
        assert!(pair_of(1).is_none());
    }

    #[test]
    fn an_element_is_in_one_pair_only() {
        let mut ids: Vec<u16> = PAIRS
            .iter()
            .flat_map(|p| [p.source, p.destination])
            .collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), PAIRS.len() * 2);
    }

    #[test]
    fn the_sides_are_compared_by_addresses_then_ports_then_macs() {
        assert!(PairClass::Address < PairClass::Port);
        assert!(PairClass::Port < PairClass::Mac);
    }
}
