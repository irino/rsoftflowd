// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! Checks a `cacheLayout` of a configuration file and makes the [`Cache`] of it
//! (`doc/GOFLOWD-CACHE-LAYOUT-DESIGN.en.md`, 4.3 and 4.6).

use crate::cache::extract::PACKET_IES;
use crate::cache::pairs::{counterpart, pair_of};
use crate::config::generated::IpfixCache;
use crate::ie::{self, Ie};

/// The enterprise number of the Reverse Information Elements (RFC 5103).
pub const REVERSE_ENTERPRISE_NUMBER: u32 = 29305;

/// The elements that give an aggregate of a flow, and can not be a flow key.
pub(crate) const AGGREGATES: [u16; 10] = [1, 2, 6, 21, 22, 136, 150, 151, 152, 153];

/// The elements of a flow as a whole.  They have no reverse.
const WHOLE_FLOW: [u16; 7] = [21, 22, 136, 150, 151, 152, 153];

/// The keys of a bidirectional Cache that have the same value in both directions, besides the
/// pairs of directional Key Fields.
const SAME_IN_BOTH_DIRECTIONS: [u16; 3] = [4, 58, 60];

/// What a `cacheField` says.
#[derive(Clone, Debug, Default)]
pub struct FieldSpec {
    pub name: String,
    pub ie_name: Option<String>,
    pub ie_id: Option<u16>,
    pub length: Option<u16>,
    pub enterprise_number: Option<u32>,
    pub is_flow_key: bool,
}

/// Whether the flows of a Cache are one direction or both (design 4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableMode {
    /// The key is as it is seen; one direction is one flow.
    Uni,
    /// Both directions are one flow, and the fields have a Reverse.
    Bi,
}

/// A field of a Cache.
#[derive(Debug, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    pub ie: &'static Ie,
    /// A Reverse Information Element (the enterprise number 29305).
    pub reverse: bool,
    /// The length in octets in the Data Record.
    pub length: u16,
    pub key: bool,
}

/// A checked `cacheLayout`.
#[derive(Debug, PartialEq, Eq)]
pub struct Cache {
    pub fields: Vec<Field>,
    pub mode: TableMode,
}

fn is_key_element(id: u16) -> bool {
    PACKET_IES.contains(&id) && id != 6
}

fn is_supported(id: u16) -> bool {
    is_key_element(id) || AGGREGATES.contains(&id)
}

/// The Information Element that `spec` names.
fn resolve(spec: &FieldSpec) -> Result<&'static Ie, String> {
    let by_name = match &spec.ie_name {
        Some(name) => Some(
            ie::by_name(name)
                .ok_or_else(|| format!("ieName \"{name}\" is not an Information Element"))?,
        ),
        None => None,
    };
    let by_id = match spec.ie_id {
        Some(id) => {
            Some(ie::by_id(id).ok_or_else(|| format!("ieId {id} is not an Information Element"))?)
        }
        None => None,
    };
    let found = match (by_name, by_id) {
        (Some(a), Some(b)) if a != b => {
            return Err(format!(
                "ieName \"{}\" and ieId {} are different Information Elements",
                a.name, b.id
            ));
        }
        (Some(ie), _) | (_, Some(ie)) => ie,
        (None, None) => return Err("neither ieName nor ieId is given".to_string()),
    };
    if !is_supported(found.id) {
        return Err(format!(
            "{} ({}) is an Information Element, but is not supported",
            found.name, found.id
        ));
    }
    Ok(found)
}

/// Checks `specs` and makes the Cache.  Every error is returned, not only the first.
pub fn compile(specs: &[FieldSpec]) -> Result<Cache, Vec<String>> {
    let mut errors = Vec::new();
    let mut fields: Vec<Field> = Vec::new();
    for spec in specs {
        let mut error = |text: String| errors.push(format!("cacheField \"{}\": {text}", spec.name));
        let enterprise = spec.enterprise_number.unwrap_or(0);
        let reverse = enterprise == REVERSE_ENTERPRISE_NUMBER;
        if enterprise != 0 && !reverse {
            error(format!(
                "the enterprise number {enterprise} is not supported (only 0 and \
                 {REVERSE_ENTERPRISE_NUMBER})"
            ));
            continue;
        }
        let ie = match resolve(spec) {
            Ok(ie) => ie,
            Err(text) => {
                error(text);
                continue;
            }
        };
        let mut valid = true;
        if spec.is_flow_key && reverse {
            error("a Reverse Information Element cannot be a flow key".to_string());
            valid = false;
        } else if spec.is_flow_key && !is_key_element(ie.id) {
            error(format!("{} cannot be a flow key", ie.name));
            valid = false;
        }
        if reverse && (WHOLE_FLOW.contains(&ie.id) || pair_of(ie.id).is_some()) {
            error(format!("{} has no Reverse Information Element", ie.name));
            valid = false;
        }
        if fields.iter().any(|f| f.ie == ie && f.reverse == reverse) {
            error(format!("{} is used more than once", ie.name));
            valid = false;
        }
        let standard = ie.ty.standard_length().unwrap_or(0);
        let length = spec.length.unwrap_or(standard);
        // A field of the flow key has its standard length only.
        let length_ok = if spec.is_flow_key {
            length == standard
        } else {
            ie.ty.allows_length(length)
        };
        if !length_ok {
            error(format!(
                "ieLength {length} is not allowed for {}{}",
                ie.name,
                if spec.is_flow_key {
                    " as a flow key"
                } else {
                    ""
                }
            ));
            valid = false;
        }
        if valid {
            fields.push(Field {
                name: spec.name.clone(),
                ie,
                reverse,
                length,
                key: spec.is_flow_key,
            });
        }
    }

    let mode = if fields.iter().any(|f| f.reverse) {
        TableMode::Bi
    } else {
        TableMode::Uni
    };
    if mode == TableMode::Bi {
        for field in fields.iter().filter(|f| f.key) {
            let id = field.ie.id;
            if let Some(other) = counterpart(id) {
                if !fields.iter().any(|f| f.key && f.ie.id == other) {
                    let other = ie::by_id(other).map_or("?", |ie| ie.name);
                    errors.push(format!(
                        "cacheField \"{}\": {} needs {other} as a flow key in a Cache with a \
                         Reverse Information Element",
                        field.name, field.ie.name
                    ));
                }
            } else if !SAME_IN_BOTH_DIRECTIONS.contains(&id) {
                errors.push(format!(
                    "cacheField \"{}\": {} cannot be a flow key in a Cache with a Reverse \
                     Information Element, as its value differs in the reverse direction",
                    field.name, field.ie.name
                ));
            }
        }
    }
    if errors.is_empty() {
        Ok(Cache { fields, mode })
    } else {
        Err(errors)
    }
}

/// The fields of the `cacheLayout` of `cache`, or `None` when the Cache has no `cacheLayout` (an
/// `immediateCache` and a `permanentCache` are refused before this).
pub fn specs_of(cache: &IpfixCache) -> Option<Vec<FieldSpec>> {
    macro_rules! specs {
        ($cache_layout:expr) => {
            $cache_layout.as_ref().map(|cache_layout| {
                cache_layout
                    .cache_field
                    .iter()
                    .map(|f| FieldSpec {
                        name: f.name.clone().unwrap_or_default(),
                        ie_name: f.ie_name.clone(),
                        ie_id: f.ie_id,
                        length: f.ie_length,
                        enterprise_number: f.ie_enterprise_number,
                        is_flow_key: f.is_flow_key.is_some(),
                    })
                    .collect()
            })
        };
    }
    if let Some(c) = &cache.timeout_cache {
        return specs!(c.cache_layout);
    }
    if let Some(c) = &cache.natural_cache {
        return specs!(c.cache_layout);
    }
    None
}

/// Checks the `cacheLayout` of `cache`; `None` when there is none.
pub fn compile_cache(cache: &IpfixCache) -> Option<Result<Cache, Vec<String>>> {
    specs_of(cache).map(|specs| compile(&specs))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(name: &str, ie_name: &str, key: bool) -> FieldSpec {
        FieldSpec {
            name: name.to_string(),
            ie_name: Some(ie_name.to_string()),
            is_flow_key: key,
            ..Default::default()
        }
    }

    fn reverse(name: &str, ie_name: &str) -> FieldSpec {
        FieldSpec {
            enterprise_number: Some(REVERSE_ENTERPRISE_NUMBER),
            ..field(name, ie_name, false)
        }
    }

    fn errors(specs: &[FieldSpec]) -> Vec<String> {
        compile(specs).expect_err("the Cache is not valid")
    }

    fn one_error(specs: &[FieldSpec], text: &str) {
        let found = errors(specs);
        assert!(found.iter().any(|e| e.contains(text)), "{text}: {found:?}");
    }

    #[test]
    fn a_unidirectional_cache() {
        let cache = compile(&[
            field("a", "protocolIdentifier", true),
            field("b", "sourceIPv4Address", true),
            field("c", "destinationIPv4Address", true),
            field("d", "sourceTransportPort", true),
            field("e", "destinationTransportPort", true),
            field("f", "octetDeltaCount", false),
            field("g", "packetDeltaCount", false),
            field("h", "flowStartMilliseconds", false),
            field("i", "ipClassOfService", false),
        ])
        .unwrap();
        assert_eq!(cache.mode, TableMode::Uni);
        assert_eq!(cache.fields.len(), 9);
        assert_eq!(cache.fields[1].length, 4);
        assert_eq!(cache.fields[5].length, 8);
        assert!(cache.fields[0].key && !cache.fields[5].key);
    }

    #[test]
    fn a_cache_without_a_key_is_one_flow() {
        let cache = compile(&[field("a", "octetDeltaCount", false)]).unwrap();
        assert!(cache.fields.iter().all(|f| !f.key));
    }

    #[test]
    fn the_element_is_found_by_name_or_by_number() {
        let by_id = FieldSpec {
            ie_name: None,
            ie_id: Some(8),
            ..field("a", "", true)
        };
        assert_eq!(
            compile(&[by_id]).unwrap().fields[0].ie.name,
            "sourceIPv4Address"
        );
        let both = FieldSpec {
            ie_id: Some(8),
            ..field("a", "sourceIPv4Address", true)
        };
        assert!(compile(&[both]).is_ok());
    }

    #[test]
    fn an_element_that_cannot_be_found() {
        let different = FieldSpec {
            ie_id: Some(12),
            ..field("a", "sourceIPv4Address", true)
        };
        one_error(&[different], "are different Information Elements");
        let neither = FieldSpec {
            ie_name: None,
            ..field("a", "", false)
        };
        one_error(&[neither], "neither ieName nor ieId is given");
        one_error(
            &[field("a", "noSuchElement", false)],
            "is not an Information Element",
        );
        let unknown_id = FieldSpec {
            ie_name: None,
            ie_id: Some(9999),
            ..field("a", "", false)
        };
        one_error(&[unknown_id], "ieId 9999 is not an Information Element");
        // In the registry, and not supported.
        one_error(
            &[field("a", "bgpSourceAsNumber", false)],
            "is not supported",
        );
        // The name is case sensitive, as in the registry.
        one_error(
            &[field("a", "octetdeltacount", false)],
            "is not an Information Element",
        );
    }

    #[test]
    fn every_error_is_returned() {
        let found = errors(&[
            field("a", "noSuchElement", false),
            field("b", "noSuchToo", false),
        ]);
        assert_eq!(found.len(), 2);
    }

    #[test]
    fn an_enterprise_number_other_than_0_and_29305() {
        let specific = FieldSpec {
            enterprise_number: Some(9),
            ..field("a", "octetDeltaCount", false)
        };
        one_error(&[specific], "the enterprise number 9 is not supported");
        let iana = FieldSpec {
            enterprise_number: Some(0),
            ..field("a", "octetDeltaCount", false)
        };
        assert!(compile(&[iana]).is_ok());
    }

    #[test]
    fn an_element_used_twice_and_an_aggregate_as_a_key() {
        one_error(
            &[
                field("a", "octetDeltaCount", false),
                field("b", "octetDeltaCount", false),
            ],
            "octetDeltaCount is used more than once",
        );
        one_error(
            &[field("a", "octetDeltaCount", true)],
            "cannot be a flow key",
        );
        one_error(
            &[field("a", "tcpControlBits", true)],
            "cannot be a flow key",
        );
    }

    #[test]
    fn the_length_of_a_field() {
        let counter = FieldSpec {
            length: Some(4),
            ..field("a", "octetDeltaCount", false)
        };
        assert_eq!(compile(&[counter]).unwrap().fields[0].length, 4);
        let too_long = FieldSpec {
            length: Some(9),
            ..field("a", "octetDeltaCount", false)
        };
        one_error(&[too_long], "ieLength 9 is not allowed for octetDeltaCount");
        let address = FieldSpec {
            length: Some(2),
            ..field("a", "ipClassOfService", false)
        };
        one_error(&[address], "ieLength 2 is not allowed");
        // A key has the standard length only.
        let reduced_key = FieldSpec {
            length: Some(1),
            ..field("a", "sourceTransportPort", true)
        };
        one_error(&[reduced_key], "as a flow key");
        let standard_key = FieldSpec {
            length: Some(2),
            ..field("a", "sourceTransportPort", true)
        };
        assert!(compile(&[standard_key]).is_ok());
        // The same length as a non-key is fine.
        let reduced_port = FieldSpec {
            length: Some(1),
            ..field("a", "sourceTransportPort", false)
        };
        assert_eq!(compile(&[reduced_port]).unwrap().fields[0].length, 1);
    }

    fn biflow() -> Vec<FieldSpec> {
        vec![
            field("a", "protocolIdentifier", true),
            field("b", "sourceIPv4Address", true),
            field("c", "destinationIPv4Address", true),
            field("d", "sourceTransportPort", true),
            field("e", "destinationTransportPort", true),
            field("f", "octetDeltaCount", false),
            reverse("g", "octetDeltaCount"),
            field("h", "packetDeltaCount", false),
            reverse("i", "packetDeltaCount"),
            reverse("j", "tcpControlBits"),
            reverse("k", "ipClassOfService"),
        ]
    }

    #[test]
    fn a_reverse_element_makes_a_bidirectional_cache() {
        let cache = compile(&biflow()).unwrap();
        assert_eq!(cache.mode, TableMode::Bi);
        assert!(cache.fields[6].reverse && !cache.fields[5].reverse);
        // The reverse of an element is not the element itself.
        assert_eq!(cache.fields[5].ie, cache.fields[6].ie);
    }

    #[test]
    fn what_a_reverse_element_cannot_be() {
        let mut specs = biflow();
        specs.push(FieldSpec {
            is_flow_key: true,
            ..reverse("x", "vlanId")
        });
        one_error(&specs, "a Reverse Information Element cannot be a flow key");
        for name in ["flowStartMilliseconds", "flowEndReason", "flowEndSeconds"] {
            let mut specs = biflow();
            specs.push(reverse("x", name));
            one_error(&specs, "has no Reverse Information Element");
        }
        let mut specs = biflow();
        specs.push(reverse("x", "sourceIPv4Address"));
        one_error(&specs, "has no Reverse Information Element");
    }

    #[test]
    fn the_keys_of_a_bidirectional_cache() {
        // One end of a pair alone.
        let mut specs = biflow();
        specs.retain(|s| s.name != "c");
        one_error(&specs, "sourceIPv4Address needs destinationIPv4Address");
        // A key whose value changes in the reverse direction.
        for name in [
            "ipClassOfService",
            "icmpTypeCodeIPv4",
            "flowLabelIPv6",
            "fragmentIdentification",
        ] {
            let mut specs = biflow();
            specs.push(field("x", name, true));
            one_error(&specs, "differs in the reverse direction");
        }
        // The same keys are fine without a Reverse.
        let mut specs: Vec<FieldSpec> = biflow()
            .into_iter()
            .filter(|s| s.enterprise_number.is_none())
            .collect();
        specs.push(field("x", "ipClassOfService", true));
        specs.retain(|s| s.name != "c");
        assert_eq!(compile(&specs).unwrap().mode, TableMode::Uni);
        // Keys that are the same in both directions.
        let mut specs = biflow();
        specs.push(field("x", "ipVersion", true));
        specs.push(field("y", "vlanId", true));
        assert!(compile(&specs).is_ok());
    }

    #[test]
    fn the_cache_is_made_from_the_configuration() {
        let text = r#"{"name": "C", "timeoutCache": {"cacheLayout": {"cacheField": [
            {"name": "A", "ieName": "sourceIPv4Address", "isFlowKey": [null]},
            {"name": "B", "ieId": 1, "ieLength": 4}]}}}"#;
        let cache: IpfixCache = serde_json::from_str(text).unwrap();
        let compiled = compile_cache(&cache).unwrap().unwrap();
        assert_eq!(compiled.fields.len(), 2);
        assert!(compiled.fields[0].key);
        assert_eq!(compiled.fields[1].length, 4);
        let natural = text.replace("timeoutCache", "naturalCache");
        let cache: IpfixCache = serde_json::from_str(&natural).unwrap();
        assert!(compile_cache(&cache).unwrap().is_ok());
        let no_cache_layout: IpfixCache = serde_json::from_str(r#"{"name": "C"}"#).unwrap();
        assert!(compile_cache(&no_cache_layout).is_none());
    }
}
