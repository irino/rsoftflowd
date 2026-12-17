// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! Puts the settings of a configuration into the options of the command line.
//!
//! What the file says wins over the command line, with a warning.  What the file does not say
//! is left to the command line.

use super::generated::{Direction, Ipfix};
use crate::opts::RsoftflowdArgs;

/// The warnings that the changes made.
#[derive(Default)]
pub(crate) struct Warnings(pub(crate) Vec<String>);

impl Warnings {
    /// Warns when the option `id`, written `option`, was given on the command line.
    pub(crate) fn overrides(&mut self, args: &RsoftflowdArgs, id: &str, option: &str) {
        if args.from_command_line.iter().any(|given| given == id) {
            self.0
                .push(format!("the configuration file overrides {option}"));
        }
    }
}

/// Changes `args` as the Observation Point of `config` says.  `resolve()` has checked that
/// there is exactly one.
pub fn apply(config: &Ipfix, args: &mut RsoftflowdArgs) -> Result<Vec<String>, Vec<String>> {
    let mut warnings = Warnings::default();
    let mut errors = Vec::new();
    for point in &config.observation_point {
        let file = point.offline_file.as_ref();
        let interface = point.if_name.first();
        if file.is_some() || interface.is_some() {
            warnings.overrides(args, "interface", "-i");
            warnings.overrides(args, "pcap_file", "-r");
            warnings.overrides(args, "recv_port", "-R");
            args.recv_port = None;
            args.pcap_file = file.cloned();
            // -i is "[idx:]interface", so a name with a colon needs an index before it.
            args.interface = interface.filter(|_| file.is_none()).map(|name| {
                if name.contains(':') {
                    format!("0:{name}")
                } else {
                    name.clone()
                }
            });
        }
        if let Some(promiscuous) = point.promiscuous {
            warnings.overrides(args, "no_promisc", "-N");
            args.no_promisc = !promiscuous;
        }
        if let Some(length) = point.snap_length {
            warnings.overrides(args, "capture_length", "-C");
            match u32::try_from(length) {
                Ok(length) => args.capture_length = Some(length),
                Err(_) => errors.push(format!("observationPoint: snapLength {length} is negative")),
            }
        }
        if matches!(point.direction, Some(Direction::Ingress | Direction::Egress)) {
            warnings.0.push(
                "observationPoint: direction is not supported yet, both directions are observed"
                    .to_string(),
            );
        }
    }
    if errors.is_empty() {
        Ok(warnings.0)
    } else {
        Err(errors)
    }
}
