// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The settings that rsoftflowd cannot do, so that they are refused and not ignored
//! (`doc/GOFLOWD-INTEGRATION.en.md`).
//!
//! A setting that an option of rsoftflowd can do, and that is not connected to it yet, is not
//! listed here.  The Selectors are checked by `crate::selector`.

use super::generated::Ipfix;

/// One line for each setting of `config` that is not supported.
pub fn check(config: &Ipfix) -> Vec<String> {
    let mut errors = Vec::new();
    let mut refuse = |present: bool, place: &str, name: &str| {
        if present {
            errors.push(format!("{place}: {name} is not supported"));
        }
    };
    refuse(
        !config.collecting_process.is_empty(),
        "ipfix",
        "collectingProcess",
    );
    for point in &config.observation_point {
        let place = "observationPoint";
        refuse(point.if_name.len() > 1, place, "more than one ifName");
        refuse(!point.if_index.is_empty(), place, "ifIndex");
        refuse(
            !point.ent_physical_name.is_empty(),
            place,
            "entPhysicalName",
        );
        refuse(
            !point.ent_physical_index.is_empty(),
            place,
            "entPhysicalIndex",
        );
        refuse(
            point.pcapgo_implementation.is_some(),
            place,
            "pcapgoImplementation",
        );
        refuse(
            point.max_observing_packets.is_some(),
            place,
            "maxObservingPackets",
        );
    }
    for cache in &config.cache {
        refuse(cache.immediate_cache.is_some(), "cache", "immediateCache");
        refuse(cache.permanent_cache.is_some(), "cache", "permanentCache");
        // The model allows exportInterval in a permanentCache only (a "when" statement, which
        // validate() does not check).
        let interval = cache
            .timeout_cache
            .as_ref()
            .is_some_and(|c| c.export_interval.is_some())
            || cache
                .natural_cache
                .as_ref()
                .is_some_and(|c| c.export_interval.is_some());
        refuse(interval, "cache", "exportInterval outside permanentCache");
    }
    for exporter in &config.exporting_process {
        let place = "exportingProcess";
        let fallback = exporter
            .export_mode
            .as_deref()
            .is_some_and(|m| m.ends_with("fallback"));
        refuse(fallback, place, "exportMode fallback");
        refuse(!exporter.options.is_empty(), place, "options");
        for destination in &exporter.destination {
            refuse(destination.file_writer.is_some(), place, "fileWriter");
            macro_rules! common {
                ($exporter:expr) => {
                    if let Some(e) = $exporter {
                        refuse(
                            e.transport_layer_security.is_some(),
                            place,
                            "transportLayerSecurity",
                        );
                        refuse(e.send_buffer_size.is_some(), place, "sendBufferSize");
                        refuse(e.rate_limit.is_some(), place, "rateLimit");
                    }
                };
            }
            common!(&destination.udp_exporter);
            common!(&destination.tcp_exporter);
            common!(&destination.sctp_exporter);
        }
    }
    errors
}
