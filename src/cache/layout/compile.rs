// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! Checks a `cacheLayout` of a configuration file and makes the [`Layout`] of it
//! (`doc/deprecated/GOFLOWD-CACHE-LAYOUT-DESIGN.en.md`, 4.3 and 4.6).

use crate::cache::layout::extract::PACKET_IES;
use crate::cache::layout::pairs::{counterpart, pair_of};
use crate::config::generated::{IpfixCache, LayoutDirection};
use crate::ie::{self, Ie};

/// The enterprise number of the Reverse Information Elements (RFC 5103).
pub const REVERSE_ENTERPRISE_NUMBER: u32 = 29305;

/// The elements that give an aggregate of a flow, and can not be a flow key.
pub(crate) const AGGREGATES: [u16; 29] = [
    1, 2, 6, 10, 14, 21, 22, 61, 136, 150, 151, 152, 153, 154, 155, 156, 157, 301, 312, 313, 314,
    315, 316, 317, 322, 323, 324, 325, 326,
];

/// The elements of a flow as a whole.  They have no reverse.
const WHOLE_FLOW: [u16; 26] = [
    10, 14, 21, 22, 61, 136, 150, 151, 152, 153, 154, 155, 156, 157, 301, 312, 313, 314, 315, 316,
    317, 322, 323, 324, 325, 326,
];

/// The length in octets of a fixed-size Information Element, including the MPLS label stack
/// sections (70 to 79), which are `octetArray` in the registry and 3 octets (Label, Exp and S) in
/// softflowd.
pub(crate) fn fixed_length(ie: &Ie) -> Option<u16> {
    if (70..=79).contains(&ie.id) {
        Some(3)
    } else {
        ie.ty.standard_length()
    }
}

/// The keys of a bidirectional Layout that have the same value in both directions, besides the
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

/// Whether the flows of a Layout are one direction or both (design 4.2): the leaf `direction` of
/// `cacheLayout`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableMode {
    /// The key is as it is seen; one direction is one flow.
    Uni,
    /// Both directions are one flow.  With a Reverse field a flow is one record; without it,
    /// one record for each direction.
    Bi,
}

impl From<&LayoutDirection> for TableMode {
    fn from(direction: &LayoutDirection) -> Self {
        match direction {
            LayoutDirection::Unidirectional => TableMode::Uni,
            LayoutDirection::Bidirectional => TableMode::Bi,
        }
    }
}

/// A field of a Layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    pub ie: &'static Ie,
    /// A Reverse Information Element (the enterprise number 29305).
    pub reverse: bool,
    /// The length in octets in the Data Record; `VARIABLE_LENGTH` for a packet section.
    pub length: u16,
    /// The most octets of a packet section; 0 for the other fields.
    pub max_octets: u16,
    pub key: bool,
}

/// The Field Length of a variable-length Information Element (RFC 7011 section 7).
pub const VARIABLE_LENGTH: u16 = 65535;
/// ipHeaderPacketSection, ipPayloadPacketSection, dataLinkFrameSection,
/// mplsLabelStackSection and mplsPayloadPacketSection.
pub(crate) const SECTIONS: [u16; 5] = [313, 314, 315, 316, 317];
/// `ieLength` of a section that has none, and the largest one: the whole payload is not
/// exported by default (RFC 5476 section 7).
const DEFAULT_SECTION_OCTETS: u16 = 64;
/// A jumbo frame.
const MAX_SECTION_OCTETS: u16 = 9216;
/// The elements of a Packet Report (RFC 5476 section 6.4), for an immediateCache.
const REPORT_ELEMENTS: [u16; 12] = [301, 312, 313, 314, 315, 316, 317, 322, 323, 324, 325, 326];

/// What the file says about a Layout besides its fields: the leaves of `cacheLayout` in
/// `rsoftflowd.yang`, and `counterWatermark` of its Cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    /// `exportInterval` of a `permanentCache`, whose flows do not expire.
    pub export_interval: Option<u32>,
    /// An `immediateCache`: each packet is one record, so there is no flow key.
    pub immediate: bool,
    /// `direction`.
    pub mode: TableMode,
    /// `ipv4MapIPv6`: a Layout that has the IPv6 address elements measures IPv4 packets too, with
    /// the IPv4-mapped addresses (not defined by the IPFIX information model).
    pub ipv4_map_ipv6: bool,
    /// `icmpTypeCodeAsDestinationTransportPort`: an ICMP or ICMPv6 packet has
    /// `destinationTransportPort` (11) as `type * 256 + code` and `sourceTransportPort` (7) as 0
    /// (not defined by the IPFIX information model).
    pub icmp_type_code_as_destination_transport_port: bool,
    /// Whether a missing value for a key field is treated as 0 instead of NotMatching.
    pub zero_missing_keys: bool,
    /// `counterWatermark`: the level of the counters, in percent of the largest value of their
    /// fields, above which a flow is expired.
    pub counter_watermark: u8,
}

/// The YANG default of `counterWatermark`.
pub fn default_counter_watermark() -> u8 {
    IpfixCache::default().counter_watermark_or_default()
}

/// A mode alone is the settings of the strict Layout.
impl From<TableMode> for Settings {
    fn from(mode: TableMode) -> Self {
        Settings {
            immediate: false,
            export_interval: None,
            mode,
            ipv4_map_ipv6: false,
            icmp_type_code_as_destination_transport_port: false,
            zero_missing_keys: false,
            counter_watermark: default_counter_watermark(),
        }
    }
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            immediate: false,
            export_interval: None,
            mode: TableMode::Uni,
            ipv4_map_ipv6: false,
            icmp_type_code_as_destination_transport_port: false,
            zero_missing_keys: false,
            counter_watermark: default_counter_watermark(),
        }
    }
}

/// A checked `cacheLayout`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    pub fields: Vec<Field>,
    /// The Layout of an `immediateCache`.
    pub immediate: bool,
    /// The seconds between the Flow Records of a `permanentCache`.
    pub export_interval: Option<u32>,
    pub mode: TableMode,
    /// IPv4 packets are measured with the mapped addresses.  It is true only when the leaf is true
    /// and the Layout has an IPv6 address element as a flow key; then the address family is a
    /// part of the flow key too.
    pub ipv4_map_ipv6: bool,
    /// ICMP and ICMPv6 packets have `destinationTransportPort` as `type * 256 + code` and
    /// `sourceTransportPort` as 0.
    pub icmp_type_code_as_destination_transport_port: bool,
    /// Whether missing key values are treated as 0.
    pub zero_missing_keys: bool,
    /// Only for the preset: the MPLS label stack is a part of the flow key, and the flows keep
    /// what `dump-flows` shows, as the fixed flow table does.
    pub softflowd_keys: bool,
    /// `counterWatermark`, in percent (1 to 100).
    pub counter_watermark: u8,
    /// What is accepted and is not as it should be, for the log at the start.
    pub warnings: Vec<String>,
}

/// ingressInterface and egressInterface are not in the packet: the caller gives the interface.
/// As a key field each interface has its own flows; as a non-key field the value is that of
/// the first packet of the flow (as `match` and `collect` of Flexible NetFlow).
pub(crate) const INTERFACES: [u16; 2] = [10, 14];

fn is_key_element(id: u16) -> bool {
    (PACKET_IES.contains(&id) && id != 6) || INTERFACES.contains(&id)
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

/// Checks `specs` and makes the Layout of `settings` (a `TableMode` alone is the strict
/// settings).  Every error is returned, not only the first.
pub fn compile(specs: &[FieldSpec], settings: impl Into<Settings>) -> Result<Layout, Vec<String>> {
    let settings = settings.into();
    let mode = settings.mode;
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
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
        // RFC 6728 section 4.3.2: the fields of an immediateCache have no isFlowKey.
        if settings.immediate && (spec.is_flow_key || reverse) {
            error(
                "an immediateCache has no flow key and no Reverse Information Element".to_string(),
            );
            continue;
        }
        if !settings.immediate && REPORT_ELEMENTS.contains(&ie.id) {
            error(format!("{} is for an immediateCache", ie.name));
            continue;
        }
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
        // Each digest Hash Function has its own digestHashValue.
        if ie.id != 326 && fields.iter().any(|f| f.ie == ie && f.reverse == reverse) {
            error(format!("{} is used more than once", ie.name));
            valid = false;
        }
        let standard = fixed_length(ie).unwrap_or(0);
        let length = spec.length.unwrap_or(standard);
        // A field of the flow key has its standard length only.  The MPLS label stack sections
        // (70 to 79) are always 3 octets (Label, Exp and S).
        let section = SECTIONS.contains(&ie.id);
        let max_octets = if section {
            spec.length.unwrap_or(DEFAULT_SECTION_OCTETS)
        } else {
            0
        };
        let length = if section { VARIABLE_LENGTH } else { length };
        let length_ok = if section {
            (1..=MAX_SECTION_OCTETS).contains(&max_octets)
        } else if (70..=79).contains(&ie.id) {
            length == 3
        } else if spec.is_flow_key {
            length == standard
        } else {
            ie.ty.allows_length(length)
        };
        if !length_ok {
            error(format!(
                "ieLength {} is not allowed for {}{}",
                spec.length.unwrap_or(length),
                ie.name,
                if spec.is_flow_key {
                    " as a flow key"
                } else {
                    ""
                }
            ));
            valid = false;
        }
        if valid && reverse && mode == TableMode::Uni {
            // Nothing is stored for it: its value is 0 (RFC 6728 asks a Cache that has a Reverse
            // Information Element to make its Data Records as RFC 5103 says).
            warnings.push(format!(
                "cacheField \"{}\": {} is a Reverse Information Element in a unidirectional \
                 cacheLayout, so its value is always 0",
                spec.name, ie.name
            ));
        }
        if valid {
            fields.push(Field {
                name: spec.name.clone(),
                ie,
                reverse,
                length,
                max_octets,
                key: spec.is_flow_key,
            });
        }
    }

    // The padding of a Set has to be shorter than any record (RFC 7011 section 3.3.1).
    let shortest: usize = fields
        .iter()
        .map(|f| {
            if f.length == VARIABLE_LENGTH {
                1
            } else {
                usize::from(f.length)
            }
        })
        .sum();
    if fields.iter().any(|f| f.length == VARIABLE_LENGTH) && shortest < 4 {
        errors
            .push("a cacheLayout with a packet section needs other fields of 3 octets".to_string());
    }

    // Without a source or destination key the two directions of a flow cannot be told apart
    // (RFC 5103 section 4).
    if fields.iter().any(|f| f.reverse)
        && !fields.iter().any(|f| f.key && pair_of(f.ie.id).is_some())
    {
        errors.push(
            "a cacheLayout with a Reverse Information Element needs a source or destination \
             flow key"
                .to_string(),
        );
    }

    if mode == TableMode::Bi {
        for field in fields.iter().filter(|f| f.key) {
            let id = field.ie.id;
            if let Some(other) = counterpart(id) {
                if !fields.iter().any(|f| f.key && f.ie.id == other) {
                    let other = ie::by_id(other).map_or("?", |ie| ie.name);
                    errors.push(format!(
                        "cacheField \"{}\": {} needs {other} as a flow key in a bidirectional \
                         cacheLayout",
                        field.name, field.ie.name
                    ));
                }
            } else if !SAME_IN_BOTH_DIRECTIONS.contains(&id) {
                errors.push(format!(
                    "cacheField \"{}\": {} cannot be a flow key in a bidirectional \
                     cacheLayout, as its value differs in the reverse direction",
                    field.name, field.ie.name
                ));
            }
        }
    }
    // `ipv4MapIPv6` has a meaning only for a Layout that has the IPv6 address elements as keys.
    // The IPv4 address elements as keys too would never match a packet: no packet has both.
    let key_of = |ids: [u16; 2]| fields.iter().any(|f| f.key && ids.contains(&f.ie.id));
    let (has_v4_keys, has_v6_keys) = (key_of([8, 12]), key_of([27, 28]));
    if settings.ipv4_map_ipv6 && has_v4_keys && has_v6_keys {
        errors.push(
            "ipv4MapIPv6 is true, so the IPv4 address elements (8, 12) and the IPv6 address \
             elements (27, 28) cannot both be flow keys: no packet has both"
                .to_string(),
        );
    }
    if errors.is_empty() {
        Ok(Layout {
            fields,
            immediate: settings.immediate,
            export_interval: settings.export_interval,
            mode,
            ipv4_map_ipv6: settings.ipv4_map_ipv6 && has_v6_keys,
            icmp_type_code_as_destination_transport_port: settings
                .icmp_type_code_as_destination_transport_port,
            zero_missing_keys: settings.zero_missing_keys,
            softflowd_keys: false,
            counter_watermark: settings.counter_watermark,
            warnings,
        })
    } else {
        Err(errors)
    }
}

/// `exportInterval` of a `permanentCache` that has none (RFC 6728 leaves it to the device).
const DEFAULT_EXPORT_INTERVAL: u32 = 60;

/// The fields and the settings (`direction`, `ipv4MapIPv6` and
/// `icmpTypeCodeAsDestinationTransportPort`) of the `cacheLayout` of `cache`, or `None` when the
/// Cache has no Layout.  A
/// setting is the one of the file or its default in `rsoftflowd.yang`.
pub fn specs_of(cache: &IpfixCache) -> Option<(Vec<FieldSpec>, Settings)> {
    macro_rules! specs {
        ($layout:expr) => {
            $layout.as_ref().map(|layout| {
                let fields = layout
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
                    .collect();
                let settings = Settings {
                    immediate: false,
                    export_interval: None,
                    mode: TableMode::from(&layout.direction_or_default()),
                    ipv4_map_ipv6: layout.ipv4_map_ipv6_or_default(),
                    icmp_type_code_as_destination_transport_port: layout
                        .icmp_type_code_as_destination_transport_port_or_default(),
                    zero_missing_keys: false,
                    counter_watermark: cache.counter_watermark_or_default(),
                };
                (fields, settings)
            })
        };
    }
    if let Some(c) = &cache.timeout_cache {
        return specs!(c.cache_layout);
    }
    if let Some(c) = &cache.natural_cache {
        return specs!(c.cache_layout);
    }
    if let Some(c) = &cache.permanent_cache {
        let interval = c.export_interval.unwrap_or(DEFAULT_EXPORT_INTERVAL).max(1);
        return specs!(c.cache_layout).map(|(fields, settings)| {
            let settings = Settings {
                export_interval: Some(interval),
                ..settings
            };
            (fields, settings)
        });
    }
    // An immediateCache has none of the leaves that rsoftflowd adds for a flow key.
    if let Some(c) = &cache.immediate_cache {
        return c.cache_layout.as_ref().map(|layout| {
            let fields = layout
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
                .collect();
            let settings = Settings {
                immediate: true,
                icmp_type_code_as_destination_transport_port: true,
                counter_watermark: cache.counter_watermark_or_default(),
                ..Settings::default()
            };
            (fields, settings)
        });
    }
    None
}

/// Checks the `cacheLayout` of `cache`; `None` when there is none.
pub fn compile_cache(cache: &IpfixCache) -> Option<Result<Layout, Vec<String>>> {
    specs_of(cache).map(|(specs, settings)| compile(&specs, settings))
}

/// For the tests: the direction that the Reverse fields of `specs` mean, bidirectional when there
/// is one (what the tests of the Layouts say, from before the leaf `direction`).
#[cfg(test)]
pub(crate) fn mode_by_reverse(specs: &[FieldSpec]) -> TableMode {
    let reverse = specs
        .iter()
        .any(|s| s.enterprise_number == Some(REVERSE_ENTERPRISE_NUMBER));
    if reverse {
        TableMode::Bi
    } else {
        TableMode::Uni
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile_by_reverse(specs: &[FieldSpec]) -> Result<Layout, Vec<String>> {
        compile(specs, mode_by_reverse(specs))
    }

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
        compile_by_reverse(specs).expect_err("the Layout is not valid")
    }

    fn one_error(specs: &[FieldSpec], text: &str) {
        let found = errors(specs);
        assert!(found.iter().any(|e| e.contains(text)), "{text}: {found:?}");
    }

    #[test]
    fn a_unidirectional_layout() {
        let layout = compile_by_reverse(&[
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
        assert_eq!(layout.mode, TableMode::Uni);
        assert_eq!(layout.fields.len(), 9);
        assert_eq!(layout.fields[1].length, 4);
        assert_eq!(layout.fields[5].length, 8);
        assert!(layout.fields[0].key && !layout.fields[5].key);
    }

    #[test]
    fn a_layout_without_a_key_is_one_flow() {
        let layout = compile_by_reverse(&[field("a", "octetDeltaCount", false)]).unwrap();
        assert!(layout.fields.iter().all(|f| !f.key));
    }

    #[test]
    fn the_element_is_found_by_name_or_by_number() {
        let by_id = FieldSpec {
            ie_name: None,
            ie_id: Some(8),
            ..field("a", "", true)
        };
        assert_eq!(
            compile_by_reverse(&[by_id]).unwrap().fields[0].ie.name,
            "sourceIPv4Address"
        );
        let both = FieldSpec {
            ie_id: Some(8),
            ..field("a", "sourceIPv4Address", true)
        };
        assert!(compile_by_reverse(&[both]).is_ok());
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
        assert!(compile_by_reverse(&[iana]).is_ok());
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
        assert_eq!(compile_by_reverse(&[counter]).unwrap().fields[0].length, 4);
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
        assert!(compile_by_reverse(&[standard_key]).is_ok());
        // The same length as a non-key is fine.
        let reduced_port = FieldSpec {
            length: Some(1),
            ..field("a", "sourceTransportPort", false)
        };
        assert_eq!(
            compile_by_reverse(&[reduced_port]).unwrap().fields[0].length,
            1
        );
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
    fn a_reverse_element_needs_a_direction_key() {
        let specs = [
            field("a", "protocolIdentifier", true),
            reverse("b", "octetDeltaCount"),
        ];
        for mode in [TableMode::Uni, TableMode::Bi] {
            let errors = compile(&specs, mode).expect_err("no direction key");
            assert!(errors.iter().any(|e| e.contains("source or destination")));
        }
    }

    #[test]
    fn a_reverse_element_makes_a_bidirectional_layout() {
        let layout = compile_by_reverse(&biflow()).unwrap();
        assert_eq!(layout.mode, TableMode::Bi);
        assert!(layout.fields[6].reverse && !layout.fields[5].reverse);
        // The reverse of an element is not the element itself.
        assert_eq!(layout.fields[5].ie, layout.fields[6].ie);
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
    fn the_keys_of_a_bidirectional_layout() {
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
        assert_eq!(compile_by_reverse(&specs).unwrap().mode, TableMode::Uni);
        // Keys that are the same in both directions.
        let mut specs = biflow();
        specs.push(field("x", "ipVersion", true));
        specs.push(field("y", "vlanId", true));
        assert!(compile_by_reverse(&specs).is_ok());
    }

    #[test]
    fn the_layout_of_a_cache_of_the_configuration() {
        let text = r#"{"name": "C", "timeoutCache": {"cacheLayout": {"direction": "unidirectional", "cacheField": [
            {"name": "A", "ieName": "sourceIPv4Address", "isFlowKey": [null]},
            {"name": "B", "ieId": 1, "ieLength": 4}]}}}"#;
        let cache: IpfixCache = serde_json::from_str(text).unwrap();
        let layout = compile_cache(&cache).unwrap().unwrap();
        assert_eq!(layout.fields.len(), 2);
        assert!(layout.fields[0].key);
        assert_eq!(layout.fields[1].length, 4);
        let natural = text.replace("timeoutCache", "naturalCache");
        let cache: IpfixCache = serde_json::from_str(&natural).unwrap();
        assert!(compile_cache(&cache).unwrap().is_ok());
        let no_layout: IpfixCache = serde_json::from_str(r#"{"name": "C"}"#).unwrap();
        assert!(compile_cache(&no_layout).is_none());
    }

    #[test]
    fn the_direction_of_the_file_and_not_the_reverse_field_decides_the_mode() {
        let plain = [field("a", "octetDeltaCount", false)];
        assert_eq!(
            compile(&plain, TableMode::Uni).unwrap().mode,
            TableMode::Uni
        );
        // A bidirectional Layout without a Reverse field is a Layout (one record for each
        // direction, as softflowd does without -b).
        let layout = compile(&plain, TableMode::Bi).unwrap();
        assert_eq!(layout.mode, TableMode::Bi);
        assert!(layout.warnings.is_empty());
    }

    #[test]
    fn a_reverse_field_in_a_unidirectional_layout_is_a_warning() {
        let specs = [
            field("a", "octetDeltaCount", false),
            reverse("r", "octetDeltaCount"),
            field("s", "sourceTransportPort", true),
            field("d", "destinationTransportPort", true),
        ];
        let layout = compile(&specs, TableMode::Uni).unwrap();
        assert_eq!(layout.warnings.len(), 1);
        assert!(
            layout.warnings[0].contains("always 0"),
            "{:?}",
            layout.warnings
        );
        assert!(compile(&specs, TableMode::Bi).unwrap().warnings.is_empty());
    }

    #[test]
    fn the_checks_of_the_keys_of_both_directions_follow_the_direction() {
        let keys = [field("s", "sourceIPv4Address", true)];
        // The check is made without a Reverse field too.
        let errors = compile(&keys, TableMode::Bi).unwrap_err();
        assert!(
            errors[0].contains("needs destinationIPv4Address"),
            "{errors:?}"
        );
        assert!(compile(&keys, TableMode::Uni).is_ok());
        let tos = [field("t", "ipClassOfService", true)];
        assert!(compile(&tos, TableMode::Uni).is_ok());
        let errors = compile(&tos, TableMode::Bi).unwrap_err();
        assert!(
            errors[0].contains("its value differs in the reverse direction"),
            "{errors:?}"
        );
    }

    fn mapping(mode: TableMode, ipv4_map_ipv6: bool) -> Settings {
        Settings {
            immediate: false,
            export_interval: None,
            mode,
            ipv4_map_ipv6,
            icmp_type_code_as_destination_transport_port: false,
            zero_missing_keys: false,
            counter_watermark: default_counter_watermark(),
        }
    }

    #[test]
    fn ipv4_map_ipv6_has_a_meaning_only_for_a_layout_of_the_ipv6_address_elements() {
        let v6 = [
            field("s", "sourceIPv6Address", true),
            field("d", "destinationIPv6Address", true),
        ];
        let v4 = [
            field("s", "sourceIPv4Address", true),
            field("d", "destinationIPv4Address", true),
        ];
        let settings = mapping(TableMode::Bi, true);
        assert!(compile(&v6, settings).unwrap().ipv4_map_ipv6);
        assert!(
            !compile(&v6, mapping(TableMode::Bi, false))
                .unwrap()
                .ipv4_map_ipv6
        );
        // The IPv4 address elements only: the leaf is ignored.
        assert!(!compile(&v4, settings).unwrap().ipv4_map_ipv6);
        // A TableMode alone is the strict settings.
        assert!(!compile(&v6, TableMode::Bi).unwrap().ipv4_map_ipv6);
    }

    #[test]
    fn both_the_ipv4_and_the_ipv6_address_elements_as_keys_are_an_error_with_ipv4_map_ipv6() {
        let both = [
            field("s4", "sourceIPv4Address", true),
            field("d4", "destinationIPv4Address", true),
            field("s6", "sourceIPv6Address", true),
            field("d6", "destinationIPv6Address", true),
        ];
        let errors = compile(&both, mapping(TableMode::Bi, true)).unwrap_err();
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("no packet has both"), "{errors:?}");
        // As before the leaf: such a Layout is accepted, and measures no packet.
        assert!(compile(&both, mapping(TableMode::Bi, false)).is_ok());
    }

    #[test]
    fn ipv4_map_ipv6_of_the_file_is_true_when_it_is_not_in_the_file() {
        let layout = |leaves: &str| {
            let text = format!(
                r#"{{"name": "C", "timeoutCache": {{"cacheLayout": {{{leaves}"cacheField": [
                {{"name": "s", "ieName": "sourceIPv6Address", "isFlowKey": [null]}},
                {{"name": "d", "ieName": "destinationIPv6Address", "isFlowKey": [null]}}]}}}}}}"#
            );
            let cache: IpfixCache = serde_json::from_str(&text).unwrap();
            compile_cache(&cache).unwrap().unwrap()
        };
        assert!(layout("").ipv4_map_ipv6);
        assert!(layout(r#""ipv4MapIPv6": true,"#).ipv4_map_ipv6);
        assert!(!layout(r#""ipv4MapIPv6": false,"#).ipv4_map_ipv6);
    }

    #[test]
    fn icmp_type_code_as_destination_transport_port_of_the_file_is_true_when_it_is_not_in_the_file()
    {
        let layout = |leaves: &str| {
            let text = format!(
                r#"{{"name": "C", "timeoutCache": {{"cacheLayout": {{{leaves}"cacheField": [
                {{"name": "s", "ieName": "sourceTransportPort", "isFlowKey": [null]}},
                {{"name": "d", "ieName": "destinationTransportPort", "isFlowKey": [null]}}]}}}}}}"#
            );
            let cache: IpfixCache = serde_json::from_str(&text).unwrap();
            compile_cache(&cache).unwrap().unwrap()
        };
        assert!(layout("").icmp_type_code_as_destination_transport_port);
        assert!(
            layout(r#""icmpTypeCodeAsDestinationTransportPort": true,"#)
                .icmp_type_code_as_destination_transport_port
        );
        assert!(
            !layout(r#""icmpTypeCodeAsDestinationTransportPort": false,"#)
                .icmp_type_code_as_destination_transport_port
        );
    }

    #[test]
    fn mpls_label_stack_sections_have_length_three() {
        let mpls = FieldSpec {
            name: "m0".to_string(),
            ie_name: Some("mplsTopLabelStackSection".to_string()),
            is_flow_key: true,
            ..Default::default()
        };
        let layout = compile(std::slice::from_ref(&mpls), TableMode::Uni).unwrap();
        assert_eq!(layout.fields[0].length, 3);
        let with_len = |len| FieldSpec {
            length: Some(len),
            ..mpls.clone()
        };
        assert!(compile(&[with_len(3)], TableMode::Uni).is_ok());
        assert!(compile(&[with_len(4)], TableMode::Uni).is_err());
        assert!(compile(&[with_len(2)], TableMode::Uni).is_err());
    }

    #[test]
    fn microseconds_elements_are_aggregates_without_reverse() {
        let ok = [
            field("s", "flowStartMicroseconds", false),
            field("e", "flowEndMicroseconds", false),
        ];
        assert!(compile(&ok, TableMode::Uni).is_ok());
        assert!(compile(&[field("s", "flowStartMicroseconds", true)], TableMode::Uni).is_err());
        let rev = FieldSpec {
            name: "rs".to_string(),
            ie_name: Some("flowStartMicroseconds".to_string()),
            enterprise_number: Some(REVERSE_ENTERPRISE_NUMBER),
            ..Default::default()
        };
        assert!(compile(&[rev], TableMode::Bi).is_err());
    }

    #[test]
    fn interface_and_direction_elements_are_aggregates_without_reverse() {
        let ok = [
            field("in", "ingressInterface", false),
            field("out", "egressInterface", false),
            field("dir", "flowDirection", false),
        ];
        assert!(compile(&ok, TableMode::Uni).is_ok());
        for name in ["ingressInterface", "egressInterface"] {
            assert!(compile(&[field("x", name, true)], TableMode::Uni).is_ok());
        }
        assert!(compile(&[field("x", "flowDirection", true)], TableMode::Uni).is_err());
        for name in ["ingressInterface", "egressInterface", "flowDirection"] {
            let rev = FieldSpec {
                name: "rx".to_string(),
                ie_name: Some(name.to_string()),
                enterprise_number: Some(REVERSE_ENTERPRISE_NUMBER),
                ..Default::default()
            };
            assert!(compile(&[rev], TableMode::Bi).is_err());
        }
    }

    #[test]
    fn the_counter_watermark_is_the_one_of_the_cache_or_99() {
        let watermark = |leaf: &str| {
            let cache: IpfixCache = serde_json::from_str(&format!(
                r#"{{"name": "c", {leaf} "timeoutCache": {{"cacheLayout": {{"cacheField":
                    [{{"name": "o", "ieName": "octetDeltaCount"}}]}}}}}}"#
            ))
            .unwrap();
            compile_cache(&cache).unwrap().unwrap().counter_watermark
        };
        assert_eq!(watermark(""), 99);
        assert_eq!(watermark(r#""counterWatermark": 50,"#), 50);
    }
}
