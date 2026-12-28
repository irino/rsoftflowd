// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The settings that rsoftflowd cannot do, so that they are refused and not ignored
//! (`doc/deprecated/GOFLOWD-INTEGRATION.en.md`).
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
    for point in &config.observation_point {
        let place = "observationPoint";
        refuse(point.if_name.len() > 1, place, "more than one ifName");
    }
    for exporter in &config.exporting_process {
        let place = "exportingProcess";
        let fallback = exporter
            .export_mode
            .as_deref()
            .is_some_and(|m| m.ends_with("fallback"));
        refuse(fallback, place, "exportMode fallback");
        // The model has extendedVersion, but the exporter does not use it yet.
        for destination in &exporter.destination {
            let extended = destination
                .udp_exporter
                .as_ref()
                .is_some_and(|e| e.extended_version.is_some())
                || destination
                    .tcp_exporter
                    .as_ref()
                    .is_some_and(|e| e.extended_version.is_some())
                || destination
                    .sctp_exporter
                    .as_ref()
                    .is_some_and(|e| e.extended_version.is_some());
            refuse(extended, place, "extendedVersion");
        }
    }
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
    fn the_leaves_of_rsoftflowd_yang_are_not_refused() {
        assert!(errors(&config("", "")).is_empty());
        let text = config(
            r#""direction": "unidirectional", "ipv4MapIPv6": false,
               "icmpTypeCodeAsDestinationTransportPort": false,"#,
            r#""splitSharedInformationElements": false,"#,
        );
        assert!(errors(&text).is_empty());
    }

    #[test]
    fn extended_version_is_allowed_only_with_ipfix_version_0_and_is_not_supported_yet() {
        use pyang_rust_runtime::Validate;

        let with = |leaves: &str| -> Ipfix {
            let text = config("", "").replace(
                r#""destinationIPAddress": "127.0.0.1""#,
                &format!(r#""destinationIPAddress": "127.0.0.1"{leaves}"#),
            );
            serde_json::from_str(&text).unwrap()
        };
        let extended = r#""rsoftflowd:extendedVersion": "ntopng""#;

        for version in ["", r#", "ipfixVersion": 10"#, r#", "ipfixVersion": 0"#] {
            assert!(with(version).validate().is_ok(), "{version}");
        }
        let allowed = with(&format!(r#", "ipfixVersion": 0, {extended}"#));
        assert!(allowed.validate().is_ok());
        assert_eq!(
            check(&allowed),
            ["exportingProcess: extendedVersion is not supported"]
        );
        for version in ["", r#", "ipfixVersion": 10"#] {
            let refused = with(&format!("{version}, {extended}"));
            assert!(refused.validate().is_err(), "{version}");
        }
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
