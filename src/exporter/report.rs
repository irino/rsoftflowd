// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2027 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The PSAMP Report Interpretation (RFC 5476 section 6.5): the Options Templates and Options
//! Data Records that tell a Collector how the packets of the Packet Reports were selected.

use crate::exporter::export_common::IPFIX_OPTION_TEMPLATE_SET_ID;
use crate::exporter::layout::pad_and_close_set;
use crate::selector::SelectorReport;

/// The first Template ID of these Options Templates; 256 is that of the option record of
/// softflowd, and the Data Templates of a configuration start at 512.
const FIRST_REPORT_TEMPLATE_ID: u16 = 257;
const LAST_REPORT_TEMPLATE_ID: u16 = 511;

const OBSERVATION_POINT_ID: u16 = 138;
const SELECTION_SEQUENCE_ID: u16 = 301;
const SELECTOR_ID: u16 = 302;
const SELECTOR_ALGORITHM: u16 = 304;

/// The most selected ranges of a `filterHash` that are reported, so that the record fits in
/// the smallest message.
const MAX_SELECTED_RANGES: usize = 16;
const HASH_SELECTED_RANGE_MIN: u16 = 331;

/// A Selection Sequence of a Cache (RFC 5476 section 3.2.2).
#[derive(Clone, Debug)]
pub struct Sequence {
    pub id: u64,
    pub observation_point: u64,
    /// `selectorId` and the report of each Selector, in the order in which they are called.
    pub selectors: Vec<(u64, SelectorReport)>,
}

/// What an Exporting Process sends to explain the Packet Reports of a Cache.
#[derive(Clone, Debug, Default)]
pub struct Report {
    /// The fields of each Options Template, by the order of their IDs.
    templates: Vec<Vec<(u16, u16)>>,
    /// Data Sets with one record each.
    definitions: Vec<Vec<u8>>,
}

impl Report {
    /// The Selection Sequence Report Interpretation of each of `sequences` and the Selector
    /// Report Interpretation of each Selector that is in one.
    pub fn new(sequences: &[Sequence]) -> Result<Self, String> {
        let mut report = Report::default();
        let mut selectors = std::collections::BTreeMap::new();
        for sequence in sequences {
            let mut values = vec![
                (SELECTION_SEQUENCE_ID, sequence.id.to_be_bytes().to_vec()),
                (
                    OBSERVATION_POINT_ID,
                    sequence.observation_point.to_be_bytes().to_vec(),
                ),
            ];
            for (id, selector) in &sequence.selectors {
                values.push((SELECTOR_ID, id.to_be_bytes().to_vec()));
                selectors.insert(*id, selector);
            }
            report.add_definition(&values)?;
        }
        for (id, selector) in selectors {
            let ranges = selector
                .parameters
                .iter()
                .filter(|(ie, _)| *ie == HASH_SELECTED_RANGE_MIN)
                .count();
            if ranges > MAX_SELECTED_RANGES {
                return Err(format!(
                    "filterHash: more than {MAX_SELECTED_RANGES} selectedRange cannot be reported"
                ));
            }
            let mut values = vec![
                (SELECTOR_ID, id.to_be_bytes().to_vec()),
                (
                    SELECTOR_ALGORITHM,
                    selector.algorithm.to_be_bytes().to_vec(),
                ),
            ];
            values.extend(selector.parameters.iter().cloned());
            report.add_definition(&values)?;
        }
        Ok(report)
    }

    /// The ID of the Options Template with these fields, which is made if there is none.
    fn template_id(&mut self, fields: Vec<(u16, u16)>) -> Result<u16, String> {
        let at = match self.templates.iter().position(|t| *t == fields) {
            Some(at) => at,
            None => {
                self.templates.push(fields);
                self.templates.len() - 1
            }
        };
        u16::try_from(at)
            .ok()
            .and_then(|at| at.checked_add(FIRST_REPORT_TEMPLATE_ID))
            .filter(|&id| id <= LAST_REPORT_TEMPLATE_ID)
            .ok_or_else(|| "too many kinds of Report Interpretation".to_string())
    }

    /// A Data Set of one record, whose first field is the scope.
    fn data_set(&mut self, values: &[(u16, Vec<u8>)]) -> Result<Vec<u8>, String> {
        let fields = values
            .iter()
            .map(|(ie, value)| (*ie, value.len() as u16))
            .collect();
        let mut set = self.template_id(fields)?.to_be_bytes().to_vec();
        set.extend_from_slice(&[0, 0]);
        for (_, value) in values {
            set.extend_from_slice(value);
        }
        pad_and_close_set(&mut set, 0);
        Ok(set)
    }

    fn add_definition(&mut self, values: &[(u16, Vec<u8>)]) -> Result<(), String> {
        let set = self.data_set(values)?;
        self.definitions.push(set);
        Ok(())
    }

    /// The Sets that go with the Templates: each with one record, and whether it is an Options
    /// Data Set.
    pub(crate) fn sets(&self) -> impl Iterator<Item = (Vec<u8>, usize, bool)> {
        let templates = (FIRST_REPORT_TEMPLATE_ID..)
            .zip(&self.templates)
            .map(|(id, fields)| (options_template_set(id, fields), 1, false));
        templates.chain(self.definitions.iter().map(|set| (set.clone(), 1, true)))
    }
}

/// An Options Template Set with one record of one scope field (RFC 7011 section 3.4.2).
fn options_template_set(id: u16, fields: &[(u16, u16)]) -> Vec<u8> {
    let mut set = IPFIX_OPTION_TEMPLATE_SET_ID.to_be_bytes().to_vec();
    set.extend_from_slice(&[0, 0]);
    for number in [id, fields.len() as u16, 1] {
        set.extend_from_slice(&number.to_be_bytes());
    }
    for (ie, length) in fields {
        set.extend_from_slice(&ie.to_be_bytes());
        set.extend_from_slice(&length.to_be_bytes());
    }
    pad_and_close_set(&mut set, 0);
    set
}

#[cfg(test)]
mod tests {
    use super::*;

    fn selector(algorithm: u16) -> SelectorReport {
        SelectorReport {
            algorithm,
            parameters: vec![(305, vec![0, 0, 0, 1]), (306, vec![0, 0, 0, 9])],
        }
    }

    #[test]
    fn sequences_and_selectors_have_their_options_templates_and_records() {
        let sequence = |id, observation_point| Sequence {
            id,
            observation_point,
            selectors: vec![(1, selector(1)), (2, selector(1))],
        };
        let report = Report::new(&[sequence(7, 1), sequence(9, 2)]).unwrap();
        let sets: Vec<_> = report.sets().collect();
        // One Template of the sequences, one of the selectors; 2 + 2 records.
        assert_eq!(sets.len(), 6);
        assert_eq!(
            sets[0].0,
            [
                0, 3, 0, 28, 1, 1, 0, 4, 0, 1, 1, 45, 0, 8, 0, 138, 0, 8, 1, 46, 0, 8, 1, 46, 0, 8,
                0, 0
            ]
        );
        let record = &sets[2].0;
        assert_eq!(record[..4], [1, 1, 0, 36]);
        assert_eq!(record[4..12], 7u64.to_be_bytes());
        assert_eq!(record[12..20], 1u64.to_be_bytes());
        assert_eq!(record[28..36], 2u64.to_be_bytes());
        assert!(!sets[1].2 && sets[2].2);
    }
}
