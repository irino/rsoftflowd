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
    let mut yet = Vec::new();
    let mut refuse_yet = |present: bool, place: &str, name: &str| {
        if present {
            yet.push(format!("{place}: {name} is not supported yet"));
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
            point.max_observing_packets.is_some(),
            place,
            "maxObservingPackets",
        );
    }
    for cache in &config.cache {
        // The leaves of rsoftflowd.yang that are in the model and not done yet (doc/GOFLOWD-CACHE-
        // LAYOUT-DESIGN.en.md, section 8).  A leaf that is not in the file stays `None`, and its
        // default is that of the model.
        macro_rules! layout_leaves {
            ($cache:expr) => {
                if let Some(layout) = $cache.as_ref().and_then(|c| c.cache_layout.as_ref()) {
                    refuse_yet(layout.direction.is_some(), "cacheLayout", "direction");
                    refuse_yet(layout.ipv4_map_ipv6.is_some(), "cacheLayout", "ipv4MapIPv6");
                    refuse_yet(
                        layout
                            .icmp_type_code_as_destination_transport_port
                            .is_some(),
                        "cacheLayout",
                        "icmpTypeCodeAsDestinationTransportPort",
                    );
                }
            };
        }
        layout_leaves!(&cache.timeout_cache);
        layout_leaves!(&cache.natural_cache);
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
        refuse_yet(
            exporter.split_shared_information_elements.is_some(),
            place,
            "splitSharedInformationElements",
        );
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
    errors.extend(yet);
    errors
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(layout_leaves: &str, exporting_leaves: &str) -> String {
        format!(
            r#"{{
          "observationPoint": [{{"name": "P", "observationDomainId": 1,
             "selectionProcess": ["S"]}}],
          "selectionProcess": [{{"name": "S",
             "selector": [{{"name": "all", "selectAll": [null]}}], "cache": "C"}}],
          "cache": [{{"name": "C", "timeoutCache": {{"maxFlows": 100,
              "cacheLayout": {{{layout_leaves}
                "cacheField": [{{"name": "A", "ieName": "sourceIPv4Address",
                                "isFlowKey": [null]}}]}}}},
             "exportingProcess": ["E"]}}],
          "exportingProcess": [{{"name": "E", {exporting_leaves}
             "destination": [{{"name": "D",
             "udpExporter": {{"destinationIPAddress": "127.0.0.1"}}}}]}}]
        }}"#
        )
    }

    fn errors(text: &str) -> Vec<String> {
        check(&serde_json::from_str::<Ipfix>(text).unwrap())
    }

    #[test]
    fn the_leaves_of_rsoftflowd_yang_that_are_not_done_yet_are_refused() {
        assert!(errors(&config("", "")).is_empty());
        let text = config(
            r#""direction": "unidirectional", "ipv4MapIPv6": false,
               "icmpTypeCodeAsDestinationTransportPort": false,"#,
            r#""splitSharedInformationElements": false,"#,
        );
        assert_eq!(
            errors(&text),
            [
                "cacheLayout: direction is not supported yet",
                "cacheLayout: ipv4MapIPv6 is not supported yet",
                "cacheLayout: icmpTypeCodeAsDestinationTransportPort is not supported yet",
                "exportingProcess: splitSharedInformationElements is not supported yet",
            ]
        );
    }

    #[test]
    fn a_leaf_that_the_model_does_not_have_is_refused_when_the_file_is_read() {
        // goflowd has this leaf for the Go library that reads the packets.
        let text = config("", "").replace(
            r#""observationDomainId": 1,"#,
            r#""observationDomainId": 1, "pcapgoImplementation": true,"#,
        );
        let error = serde_json::from_str::<Ipfix>(&text)
            .unwrap_err()
            .to_string();
        assert!(error.contains("pcapgoImplementation"), "{error}");
    }
}
