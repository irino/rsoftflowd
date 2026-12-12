// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! Packet selection processes (PSAMP / RFC 6728).
//!
//! Original: PSAMP selection processes (RFC 5475).

use crate::config::Ipfix;
use crate::config::generated::{IpfixSelectionProcess, IpfixSelectionProcessSelector};

/// Errors that can occur when building or running a selection process or selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectorError {
    /// A selector type is not yet implemented.
    UnimplementedSelector(String),
    /// Configuration is invalid or incomplete for the selector.
    InvalidConfiguration(String),
}

impl std::fmt::Display for SelectorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SelectorError::UnimplementedSelector(name) => {
                write!(f, "unimplemented selector: {name}")
            }
            SelectorError::InvalidConfiguration(msg) => {
                write!(f, "invalid selector configuration: {msg}")
            }
        }
    }
}

impl std::error::Error for SelectorError {}

/// A trait representing a single packet selector step.
pub trait Selector: Send + Sync {
    /// Determines whether a packet should be selected.
    /// Takes packet timestamp (seconds, microseconds) and raw packet bytes.
    fn select(&mut self, timestamp_secs: u64, timestamp_usecs: u32, packet: &[u8]) -> bool;
}

/// A selector that selects all packets (`selectAll`).
#[derive(Debug, Clone, Default)]
pub struct SelectAllSelector;

impl Selector for SelectAllSelector {
    fn select(&mut self, _timestamp_secs: u64, _timestamp_usecs: u32, _packet: &[u8]) -> bool {
        true
    }
}

/// A selector for systematic count-based packet sampling (`sampCountBased`).
///
/// RFC 5475 §7.1: `packetInterval` consecutive packets are sampled, followed by `packetSpace`
/// unsampled packets. If `packetSpace == 0`, all packets are selected.
/// The pattern repeats with period `packetInterval + packetSpace`.
#[derive(Debug, Clone)]
pub struct SampCountBasedSelector {
    packet_interval: u64,
    packet_space: u64,
    counter: u64,
}

impl SampCountBasedSelector {
    /// Creates a new `SampCountBasedSelector`.
    pub fn new(packet_interval: u32, packet_space: u32) -> Self {
        Self {
            packet_interval: packet_interval as u64,
            packet_space: packet_space as u64,
            counter: 0,
        }
    }
}

impl Selector for SampCountBasedSelector {
    fn select(&mut self, _timestamp_secs: u64, _timestamp_usecs: u32, _packet: &[u8]) -> bool {
        if self.packet_space == 0 {
            return true;
        }
        let period = self.packet_interval + self.packet_space;
        let rem = self.counter % period;
        self.counter = self.counter.wrapping_add(1);
        rem < self.packet_interval
    }
}

/// A selector for systematic time-based packet sampling (`sampTimeBased`).
///
/// RFC 5475 §5.1, §7.1: Packets arriving within the time window of length `timeInterval`
/// (in microseconds) are sampled, followed by a gap of length `timeSpace` (in microseconds).
/// The window reference is established by the first arriving packet.
#[derive(Debug, Clone)]
pub struct SampTimeBasedSelector {
    time_interval_us: u64,
    time_space_us: u64,
    reference_time_us: Option<u64>,
}

impl SampTimeBasedSelector {
    /// Creates a new `SampTimeBasedSelector`.
    pub fn new(time_interval: u32, time_space: u32) -> Self {
        Self {
            time_interval_us: time_interval as u64,
            time_space_us: time_space as u64,
            reference_time_us: None,
        }
    }
}

impl Selector for SampTimeBasedSelector {
    fn select(&mut self, timestamp_secs: u64, timestamp_usecs: u32, _packet: &[u8]) -> bool {
        let packet_time_us = timestamp_secs
            .wrapping_mul(1_000_000)
            .wrapping_add(timestamp_usecs as u64);
        let period = self.time_interval_us.wrapping_add(self.time_space_us);
        if period == 0 {
            return true;
        }

        let ref_us = *self.reference_time_us.get_or_insert(packet_time_us);
        if packet_time_us < ref_us {
            self.reference_time_us = Some(packet_time_us);
            return true;
        }

        let elapsed = packet_time_us - ref_us;
        let rem = elapsed % period;
        rem < self.time_interval_us
    }
}

/// A selector for n-out-of-N packet sampling (`sampRandOutOfN`).
///
/// RFC 5475 §5.2.1: `size` ($n$) packets are randomly sampled out of every population of `population` ($N$) packets.
#[derive(Debug, Clone)]
pub struct SampRandOutOfNSelector {
    size: u32,
    population: u32,
    packet_counter: u32,
    selected_indices: std::collections::BTreeSet<u32>,
}

impl SampRandOutOfNSelector {
    /// Creates a new `SampRandOutOfNSelector`.
    pub fn new(size: u32, population: u32) -> Result<Self, SelectorError> {
        if size > population || population == 0 {
            return Err(SelectorError::InvalidConfiguration(format!(
                "invalid sampRandOutOfN parameters: size={size}, population={population}"
            )));
        }
        let mut selector = Self {
            size,
            population,
            packet_counter: 0,
            selected_indices: std::collections::BTreeSet::new(),
        };
        selector.sample_new_population();
        Ok(selector)
    }

    fn sample_new_population(&mut self) {
        use rand::seq::SliceRandom;
        let mut indices: Vec<u32> = (0..self.population).collect();
        let mut rng = rand::thread_rng();
        indices.shuffle(&mut rng);
        self.selected_indices = indices.into_iter().take(self.size as usize).collect();
    }
}

impl Selector for SampRandOutOfNSelector {
    fn select(&mut self, _timestamp_secs: u64, _timestamp_usecs: u32, _packet: &[u8]) -> bool {
        let index = self.packet_counter % self.population;
        if index == 0 && self.packet_counter > 0 {
            self.sample_new_population();
        }
        self.packet_counter = self.packet_counter.wrapping_add(1);
        self.selected_indices.contains(&index)
    }
}

/// A selector for uniform probabilistic packet sampling (`sampUniProb`).
///
/// RFC 5475 §5.2.2.1: Each packet is independently sampled with probability `probability`.
#[derive(Debug, Clone)]
pub struct SampUniProbSelector {
    probability: f64,
}

impl SampUniProbSelector {
    /// Creates a new `SampUniProbSelector`.
    pub fn new(probability: f64) -> Result<Self, SelectorError> {
        if !(0.0..=1.0).contains(&probability) {
            return Err(SelectorError::InvalidConfiguration(format!(
                "invalid sampUniProb probability: {probability}"
            )));
        }
        Ok(Self { probability })
    }
}

impl Selector for SampUniProbSelector {
    fn select(&mut self, _timestamp_secs: u64, _timestamp_usecs: u32, _packet: &[u8]) -> bool {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        let r: f64 = rng.r#gen();
        r < self.probability
    }
}

/// A composite selection process consisting of serially invoked selectors.
pub struct SelectionProcess {
    name: String,
    selectors: Vec<Box<dyn Selector>>,
}

impl std::fmt::Debug for SelectionProcess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SelectionProcess")
            .field("name", &self.name)
            .finish()
    }
}

impl SelectionProcess {
    /// Creates a new `SelectionProcess` from a YANG configuration entry.
    ///
    /// When more than one Selector cannot be made, the first error is returned; [`build`] reports
    /// all of them.
    pub fn new(config: &IpfixSelectionProcess) -> Result<Self, SelectorError> {
        Self::new_collecting(config).map_err(|mut errors| errors.remove(0))
    }

    /// Like [`SelectionProcess::new`], but gives the errors of all the Selectors.  The list of
    /// errors is not empty.
    fn new_collecting(config: &IpfixSelectionProcess) -> Result<Self, Vec<SelectorError>> {
        let name = config.name.clone().unwrap_or_else(|| "unnamed".to_string());
        let mut selectors: Vec<Box<dyn Selector>> = Vec::new();
        let mut errors = Vec::new();

        // The list is "ordered-by user": the order of the array in the JSON is the order of the
        // calls.
        for sel in &config.selector {
            match make_selector(&name, sel) {
                Ok(selector) => selectors.push(selector),
                Err(e) => errors.push(e),
            }
        }
        // The model wants one Selector at least.  An empty list must not become "select all".
        if config.selector.is_empty() {
            errors.push(SelectorError::InvalidConfiguration(format!(
                "selection process '{name}' has no selector"
            )));
        }
        if errors.is_empty() {
            Ok(Self { name, selectors })
        } else {
            Err(errors)
        }
    }

    /// Evaluates a packet through all selectors in series (AND composition).
    pub fn select(&mut self, timestamp_secs: u64, timestamp_usecs: u32, packet: &[u8]) -> bool {
        for selector in &mut self.selectors {
            if !selector.select(timestamp_secs, timestamp_usecs, packet) {
                return false;
            }
        }
        true
    }

    /// Returns the name of the selection process.
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// Makes the Selector of a configuration entry.  `process` is the name of its Selection Process,
/// for the message of an error.
fn make_selector(
    process: &str,
    sel: &IpfixSelectionProcessSelector,
) -> Result<Box<dyn Selector>, SelectorError> {
    let sel_name = sel.name.as_deref().unwrap_or("unnamed selector");
    let missing = |leaf: &str, method: &str| {
        SelectorError::InvalidConfiguration(format!(
            "missing {leaf} in {method} (selector '{sel_name}' of selection process '{process}')"
        ))
    };
    if sel.select_all.is_some() {
        Ok(Box::new(SelectAllSelector))
    } else if let Some(samp) = &sel.samp_count_based {
        let interval = samp
            .packet_interval
            .ok_or_else(|| missing("packetInterval", "sampCountBased"))?;
        let space = samp
            .packet_space
            .ok_or_else(|| missing("packetSpace", "sampCountBased"))?;
        Ok(Box::new(SampCountBasedSelector::new(interval, space)))
    } else if let Some(samp) = &sel.samp_time_based {
        let interval = samp
            .time_interval
            .ok_or_else(|| missing("timeInterval", "sampTimeBased"))?;
        let space = samp
            .time_space
            .ok_or_else(|| missing("timeSpace", "sampTimeBased"))?;
        Ok(Box::new(SampTimeBasedSelector::new(interval, space)))
    } else if let Some(samp) = &sel.samp_rand_out_of_n {
        let size = samp.size.ok_or_else(|| missing("size", "sampRandOutOfN"))?;
        let population = samp
            .population
            .ok_or_else(|| missing("population", "sampRandOutOfN"))?;
        let selector = SampRandOutOfNSelector::new(size, population).map_err(|e| match e {
            SelectorError::InvalidConfiguration(msg) => SelectorError::InvalidConfiguration(
                format!("{msg} (selector '{sel_name}' of selection process '{process}')"),
            ),
            other => other,
        })?;
        Ok(Box::new(selector))
    } else if let Some(samp) = &sel.samp_uni_prob {
        let probability = samp
            .probability
            .ok_or_else(|| missing("probability", "sampUniProb"))?;
        let selector = SampUniProbSelector::new(probability).map_err(|e| match e {
            SelectorError::InvalidConfiguration(msg) => SelectorError::InvalidConfiguration(
                format!("{msg} (selector '{sel_name}' of selection process '{process}')"),
            ),
            other => other,
        })?;
        Ok(Box::new(selector))
    } else if sel.filter_match.is_some() {
        Err(SelectorError::UnimplementedSelector(format!(
            "filterMatch in selector '{sel_name}' of selection process '{process}'"
        )))
    } else if sel.filter_hash.is_some() {
        Err(SelectorError::UnimplementedSelector(format!(
            "filterHash in selector '{sel_name}' of selection process '{process}'"
        )))
    } else {
        Err(SelectorError::InvalidConfiguration(format!(
            "selector '{sel_name}' of selection process '{process}' has no recognized \
             selection method"
        )))
    }
}

/// Makes the Selection Processes of a configuration, in the order of the configuration.
///
/// Every Selector that cannot be made is reported, not only the first.
pub fn build(config: &Ipfix) -> Result<Vec<SelectionProcess>, Vec<SelectorError>> {
    let mut processes = Vec::new();
    let mut errors = Vec::new();
    for process in &config.selection_process {
        match SelectionProcess::new_collecting(process) {
            Ok(p) => processes.push(p),
            Err(mut e) => errors.append(&mut e),
        }
    }
    if errors.is_empty() {
        Ok(processes)
    } else {
        Err(errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::load;

    #[test]
    fn test_select_all_process() {
        let json = r#"{
            "observationPoint": [
                {"name": "p1", "observationDomainId": 1, "ifName": ["eth0"], "selectionProcess": ["proc1"]}
            ],
            "selectionProcess": [
                {"name": "proc1", "selector": [{"name": "s1", "selectAll": [null]}], "cache": "c1"}
            ],
            "cache": [
                {"name": "c1", "timeoutCache": {"maxFlows": 100, "activeTimeout": 1000, "idleTimeout": 1000}, "exportingProcess": ["e1"]}
            ],
            "exportingProcess": [
                {"name": "e1", "destination": [{"name": "d1", "udpExporter": {"destinationIPAddress": "127.0.0.1", "destinationPort": 2055}}]}
            ]
        }"#;

        let config = load(json).expect("valid config");
        let proc_config = &config.selection_process[0];
        let mut process = SelectionProcess::new(proc_config).expect("creates selection process");

        assert!(process.select(1234567890, 0, b"dummy packet"));
    }

    #[test]
    fn test_samp_count_based_selector() {
        let mut selector = SampCountBasedSelector::new(2, 3);
        assert!(selector.select(0, 0, b""));
        assert!(selector.select(0, 0, b""));
        assert!(!selector.select(0, 0, b""));
        assert!(!selector.select(0, 0, b""));
        assert!(!selector.select(0, 0, b""));
        assert!(selector.select(0, 0, b""));
        assert!(selector.select(0, 0, b""));

        let mut zero_space = SampCountBasedSelector::new(1, 0);
        assert!(zero_space.select(0, 0, b""));
        assert!(zero_space.select(0, 0, b""));
    }

    #[test]
    fn test_samp_time_based_selector() {
        let mut selector = SampTimeBasedSelector::new(100, 100); // 100us window, 100us space
        assert!(selector.select(0, 0, b"")); // t=0 (in window)
        assert!(selector.select(0, 50, b"")); // t=50 (in window)
        assert!(!selector.select(0, 150, b"")); // t=150 (in space)
        assert!(selector.select(0, 200, b"")); // t=200 (new window start)
    }

    #[test]
    fn test_samp_rand_out_of_n_selector() {
        let mut selector = SampRandOutOfNSelector::new(2, 5).expect("valid");
        // Test that across population of 5, exactly 2 are selected.
        let mut count = 0;
        for _ in 0..5 {
            if selector.select(0, 0, b"") {
                count += 1;
            }
        }
        assert_eq!(count, 2);
    }

    #[test]
    fn test_samp_uni_prob_selector() {
        let mut selector = SampUniProbSelector::new(1.0).expect("valid");
        assert!(selector.select(0, 0, b""));

        let mut never = SampUniProbSelector::new(0.0).expect("valid");
        assert!(!never.select(0, 0, b""));
    }
    /// A configuration whose Selection Processes are given as a JSON array of
    /// `{"name": ..., "selector": [...]}`; every one of them goes to the same cache.
    fn config_with(processes: &str) -> crate::config::Ipfix {
        load(&format!(
            r#"{{
              "observationPoint": [
                {{"name": "p1", "observationDomainId": 1, "ifName": ["eth0"],
                  "selectionProcess": ["SP1"]}}
              ],
              "selectionProcess": {processes},
              "cache": [
                {{"name": "c1", "timeoutCache": {{"maxFlows": 100, "activeTimeout": 1000,
                  "idleTimeout": 1000}}, "exportingProcess": ["e1"]}}
              ],
              "exportingProcess": [
                {{"name": "e1", "destination": [{{"name": "d1", "udpExporter":
                  {{"destinationIPAddress": "127.0.0.1", "destinationPort": 2055}}}}]}}
              ]
            }}"#
        ))
        .expect("the test configuration is valid")
    }

    #[test]
    fn build_makes_the_selection_processes_in_the_order_of_the_configuration() {
        let config = config_with(
            r#"[{"name": "SP2", "cache": "c1", "selector": [
                  {"name": "a", "selectAll": [null]},
                  {"name": "b", "sampCountBased": {"packetInterval": 1, "packetSpace": 1}}]},
                {"name": "SP1", "cache": "c1", "selector": [
                  {"name": "c", "sampUniProb": {"probability": 0.5}}]}]"#,
        );
        let processes = build(&config).expect("every method is implemented");
        let names: Vec<&str> = processes.iter().map(|p| p.name()).collect();
        assert_eq!(names, ["SP2", "SP1"]);
    }

    #[test]
    fn build_reports_every_selector_that_cannot_be_made() {
        let config = config_with(
            r#"[{"name": "SP1", "cache": "c1", "selector": [
                  {"name": "ok", "selectAll": [null]},
                  {"name": "m", "filterMatch": {"ieName": "protocolIdentifier", "value": "6"}},
                  {"name": "n", "sampRandOutOfN": {"size": 5, "population": 2}}]},
                {"name": "SP2", "cache": "c1", "selector": [
                  {"name": "h", "filterHash":
                    {"selectedRange": [{"name": "r", "min": 0, "max": 9}]}}]}]"#,
        );
        let errors = build(&config).unwrap_err();
        assert_eq!(errors.len(), 3, "{errors:?}");
        assert_eq!(
            errors[0],
            SelectorError::UnimplementedSelector(
                "filterMatch in selector 'm' of selection process 'SP1'".to_string()
            )
        );
        let SelectorError::InvalidConfiguration(msg) = &errors[1] else {
            panic!("{:?}", errors[1]);
        };
        assert!(msg.contains("size=5, population=2"), "{msg}");
        assert!(
            msg.contains("selector 'n' of selection process 'SP1'"),
            "{msg}"
        );
        assert_eq!(
            errors[2],
            SelectorError::UnimplementedSelector(
                "filterHash in selector 'h' of selection process 'SP2'".to_string()
            )
        );
    }

    #[test]
    fn a_selection_process_without_a_selector_is_not_select_all() {
        let process = IpfixSelectionProcess {
            name: Some("empty".to_string()),
            ..Default::default()
        };
        let err = SelectionProcess::new(&process).unwrap_err();
        assert_eq!(
            err,
            SelectorError::InvalidConfiguration("selection process 'empty' has no selector".into())
        );
    }
}
