// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The IPFIX Information Elements of the IANA registry.
//!
//! The table is generated from the registry by `scripts/gen_ie_table.py`, is committed, and is
//! updated by hand.  The registry is not read at run time.

#[rustfmt::skip]
mod table;

/// The abstract data type of an Information Element (RFC 7011 section 6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IeType {
    Unsigned8,
    Unsigned16,
    Unsigned32,
    Unsigned64,
    /// Added by RFC 9740.
    Unsigned256,
    Signed8,
    Signed16,
    Signed32,
    Signed64,
    Float32,
    Float64,
    Boolean,
    MacAddress,
    String,
    OctetArray,
    DateTimeSeconds,
    DateTimeMilliseconds,
    DateTimeMicroseconds,
    DateTimeNanoseconds,
    Ipv4Address,
    Ipv6Address,
    BasicList,
    SubTemplateList,
    SubTemplateMultiList,
}

impl IeType {
    /// The length in octets of the standard encoding, `None` for a type of variable length.
    pub fn standard_length(self) -> Option<u16> {
        use IeType::*;
        match self {
            Unsigned8 | Signed8 | Boolean => Some(1),
            Unsigned16 | Signed16 => Some(2),
            Unsigned32 | Signed32 | Float32 | DateTimeSeconds | Ipv4Address => Some(4),
            Unsigned64 | Signed64 | Float64 | DateTimeMilliseconds | DateTimeMicroseconds
            | DateTimeNanoseconds => Some(8),
            MacAddress => Some(6),
            Unsigned256 => Some(32),
            Ipv6Address => Some(16),
            String | OctetArray | BasicList | SubTemplateList | SubTemplateMultiList => None,
        }
    }

    /// Whether `length` is allowed for a field of this type.  Integers can be shorter than the
    /// standard length, and a float64 can be a float32 (reduced-size encoding, RFC 7011 section
    /// 6.2).  Any other type has its standard length only.  A type of variable length is not
    /// supported, so no length is allowed.
    pub fn allows_length(self, length: u16) -> bool {
        use IeType::*;
        match self {
            Unsigned16 | Unsigned32 | Unsigned64 | Unsigned256 | Signed16 | Signed32 | Signed64 => {
                (1..=self.standard_length().unwrap_or(0)).contains(&length)
            }
            Float64 => length == 4 || length == 8,
            _ => self.standard_length() == Some(length),
        }
    }
}

/// The data type semantics of an Information Element (RFC 7012 section 3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Semantics {
    Default,
    Quantity,
    TotalCounter,
    DeltaCounter,
    Identifier,
    Flags,
    List,
    SnmpCounter,
    SnmpGauge,
}

/// The status of an Information Element in the registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Current,
    Deprecated,
}

/// An Information Element of the registry, with the enterprise number 0.
#[derive(Debug, PartialEq, Eq)]
pub struct Ie {
    pub id: u16,
    pub name: &'static str,
    pub ty: IeType,
    pub semantics: Option<Semantics>,
    pub status: Status,
}

/// All the Information Elements that have a type, in the order of their numbers.
pub fn all() -> &'static [Ie] {
    &table::IES
}

/// The date of the registry that the table was made from (the `updated` of the XML).
pub fn registry_updated() -> &'static str {
    table::REGISTRY_UPDATED
}

/// The Information Element with the number `id`.
pub fn by_id(id: u16) -> Option<&'static Ie> {
    let ies = all();
    ies.binary_search_by_key(&id, |ie| ie.id)
        .ok()
        .map(|index| &ies[index])
}

/// The Information Element with the name `name`.  The case matters, as in the registry.
pub fn by_name(name: &str) -> Option<&'static Ie> {
    all().iter().find(|ie| ie.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_is_in_the_order_of_the_numbers() {
        let ies = all();
        assert!(ies.len() > 400);
        assert!(ies.windows(2).all(|pair| pair[0].id < pair[1].id));
        assert!(registry_updated().len() == 10);
    }

    #[test]
    fn a_name_and_a_number_find_the_same_element() {
        for ie in all() {
            assert_eq!(by_name(ie.name), Some(ie));
            assert_eq!(by_id(ie.id), Some(ie));
        }
        assert_eq!(by_id(0), None);
        assert_eq!(by_name("noSuchElement"), None);
        assert_eq!(by_name("octetdeltacount"), None);
    }

    #[test]
    fn the_elements_of_the_layout_are_in_the_table() {
        use IeType::*;
        // The elements that a Layout can use (doc/deprecated/GOFLOWD-CACHE-LAYOUT-DESIGN.en.md).
        let expected: [(u16, &str, IeType); 37] = [
            (1, "octetDeltaCount", Unsigned64),
            (2, "packetDeltaCount", Unsigned64),
            (4, "protocolIdentifier", Unsigned8),
            (5, "ipClassOfService", Unsigned8),
            (6, "tcpControlBits", Unsigned16),
            (7, "sourceTransportPort", Unsigned16),
            (8, "sourceIPv4Address", Ipv4Address),
            (11, "destinationTransportPort", Unsigned16),
            (12, "destinationIPv4Address", Ipv4Address),
            (21, "flowEndSysUpTime", Unsigned32),
            (22, "flowStartSysUpTime", Unsigned32),
            (27, "sourceIPv6Address", Ipv6Address),
            (28, "destinationIPv6Address", Ipv6Address),
            (31, "flowLabelIPv6", Unsigned32),
            (32, "icmpTypeCodeIPv4", Unsigned16),
            (54, "fragmentIdentification", Unsigned32),
            (56, "sourceMacAddress", MacAddress),
            (57, "postDestinationMacAddress", MacAddress),
            (58, "vlanId", Unsigned16),
            (60, "ipVersion", Unsigned8),
            (136, "flowEndReason", Unsigned8),
            (139, "icmpTypeCodeIPv6", Unsigned16),
            (150, "flowStartSeconds", DateTimeSeconds),
            (151, "flowEndSeconds", DateTimeSeconds),
            (152, "flowStartMilliseconds", DateTimeMilliseconds),
            (153, "flowEndMilliseconds", DateTimeMilliseconds),
            (176, "icmpTypeIPv4", Unsigned8),
            (177, "icmpCodeIPv4", Unsigned8),
            (178, "icmpTypeIPv6", Unsigned8),
            (179, "icmpCodeIPv6", Unsigned8),
            (180, "udpSourcePort", Unsigned16),
            (181, "udpDestinationPort", Unsigned16),
            (182, "tcpSourcePort", Unsigned16),
            (183, "tcpDestinationPort", Unsigned16),
            (193, "nextHeaderIPv6", Unsigned8),
            (195, "ipDiffServCodePoint", Unsigned8),
            (196, "ipPrecedence", Unsigned8),
        ];
        for (id, name, ty) in expected {
            let ie = by_id(id).unwrap_or_else(|| panic!("{id} is not in the table"));
            assert_eq!((ie.name, ie.ty), (name, ty), "{id}");
            assert_eq!(ie.status, Status::Current, "{name}");
        }
        assert_eq!(by_id(1).unwrap().semantics, Some(Semantics::DeltaCounter));
        assert_eq!(by_id(6).unwrap().semantics, Some(Semantics::Flags));
    }

    #[test]
    fn the_lengths_that_a_type_allows() {
        assert_eq!(IeType::Ipv6Address.standard_length(), Some(16));
        assert_eq!(IeType::String.standard_length(), None);
        // Integers can be shorter, and not longer.
        assert!(IeType::Unsigned64.allows_length(4));
        assert!(IeType::Unsigned64.allows_length(8));
        assert!(!IeType::Unsigned64.allows_length(0));
        assert!(!IeType::Unsigned64.allows_length(9));
        assert!(IeType::Signed32.allows_length(1));
        assert!(!IeType::Unsigned8.allows_length(2));
        assert_eq!(IeType::Unsigned256.standard_length(), Some(32));
        assert!(IeType::Unsigned256.allows_length(1));
        assert!(IeType::Unsigned256.allows_length(32));
        assert!(!IeType::Unsigned256.allows_length(33));
        // A float64 can be a float32; the other types keep their length.
        assert!(IeType::Float64.allows_length(4));
        assert!(!IeType::Float64.allows_length(6));
        assert!(IeType::Ipv4Address.allows_length(4));
        assert!(!IeType::Ipv4Address.allows_length(2));
        assert!(!IeType::DateTimeSeconds.allows_length(2));
        // A type of variable length is not supported.
        assert!(!IeType::String.allows_length(65535));
    }
}
