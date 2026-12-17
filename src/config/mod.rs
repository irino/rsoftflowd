// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! Reading and checking the configuration file of goflowd (RFC 6728 `ietf-ipfix-psamp` plus
//! `goflowd.yang`).
//!
//! This module only loads and validates a configuration.  Of its settings, rsoftflowd uses the
//! Selection Process so far (see `crate::selector`).
//!
//! The types in `generated.rs` are made by pyang-rust (<https://github.com/irino/pyang-rust>)
//! from the YANG modules in `yang/`, which are taken from goflowd
//! (<https://github.com/irino/goflowd>).  Do not edit `generated.rs`; make it
//! again with
//!
//! ```text
//! pyang --lax-quote-checks -p yang -f rust-serde \
//!   yang/ietf-ipfix-psamp.yang yang/goflowd.yang -o src/config/generated.rs
//! ```
//!
//! The validation covers the constraints that pyang-rust checks: range, length, pattern,
//! mandatory, list keys, min/max-elements, duplicated keys, choice, absolute-path leafref and
//! identityref.  It does not check `must`, `when`, `if-feature`, `unique`, `default`, a
//! relative leafref, or a constraint inside a `union`.  A configuration that passes it can still
//! ask for something that rsoftflowd does not implement.

// The generated code is not formatted by rustfmt.
#[rustfmt::skip]
pub mod apply;
pub mod generated;
pub mod pipeline;
pub mod unsupported;

use std::fmt;

pub use generated::Ipfix;
use pyang_rust_runtime::{Validate, ValidationError};

/// Why a configuration could not be loaded.
#[derive(Debug)]
pub enum ConfigError {
    /// The text is not JSON (RFC 7951) of the data model.
    Json(serde_json::Error),
    /// The data violates a constraint of the YANG model.
    Invalid(Vec<ValidationError>),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Json(e) => write!(f, "invalid JSON: {e}"),
            ConfigError::Invalid(errors) => {
                write!(f, "{} constraint violation(s)", errors.len())?;
                for e in errors {
                    write!(f, "\n  {e}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for ConfigError {}

/// Parses a configuration and checks the constraints of the YANG model.
pub fn load(text: &str) -> Result<Ipfix, ConfigError> {
    let config: Ipfix = serde_json::from_str(text).map_err(ConfigError::Json)?;
    config.validate().map_err(ConfigError::Invalid)?;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"{
      "observationPoint": [
        {"name": "pcap", "observationDomainId": 1, "ifName": ["eth0"],
         "direction": "ingress", "selectionProcess": ["All"]}
      ],
      "selectionProcess": [
        {"name": "All",
         "selector": [{"name": "Select all", "selectAll": [null]}],
         "cache": "Flow cache"}
      ],
      "cache": [
        {"name": "Flow cache",
         "timeoutCache": {"maxFlows": 4096, "activeTimeout": 5000, "idleTimeout": 10000,
          "cacheLayout": {"cacheField": [
            {"name": "Field 1", "ieName": "sourceIPv4Address", "isFlowKey": [null]},
            {"name": "Field 2", "ieName": "octetDeltaCount"}
          ]}},
         "exportingProcess": ["Exporter"]}
      ],
      "exportingProcess": [
        {"name": "Exporter",
         "destination": [{"name": "Collector",
           "udpExporter": {"destinationIPAddress": "127.0.0.1", "destinationPort": 2055}}]}
      ]
    }"#;

    #[test]
    fn loads_a_configuration() {
        let config = load(MINIMAL).expect("the configuration is valid");
        assert_eq!(config.observation_point.len(), 1);
        assert_eq!(config.observation_point[0].name.as_deref(), Some("pcap"));
        assert_eq!(config.observation_point[0].if_name, ["eth0"]);
        assert_eq!(config.cache.len(), 1);
        assert_eq!(config.exporting_process.len(), 1);
    }

    #[test]
    fn rejects_text_that_is_not_json() {
        assert!(matches!(load("{"), Err(ConfigError::Json(_))));
    }

    #[test]
    fn rejects_an_unknown_node() {
        let text = MINIMAL.replacen("\"cache\": [", "\"noSuchNode\": 1, \"cache\": [", 1);
        assert!(matches!(load(&text), Err(ConfigError::Json(_))));
    }

    #[test]
    fn reports_a_violation_of_the_model() {
        // An observation point without the mandatory leaf "observationDomainId".
        let text = MINIMAL.replacen("\"observationDomainId\": 1, ", "", 1);
        assert_ne!(text, MINIMAL);
        let Err(ConfigError::Invalid(errors)) = load(&text) else {
            panic!("the configuration must be refused by the model");
        };
        assert!(!errors.is_empty());
        assert!(
            ConfigError::Invalid(errors)
                .to_string()
                .contains("constraint violation")
        );
    }
}
