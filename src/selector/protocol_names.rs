// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The keywords of the IANA registry "Assigned Internet Protocol Numbers"
//! (<https://www.iana.org/assignments/protocol-numbers>, last updated 2026-03-09), for the value
//! of a `filterMatch` on `protocolIdentifier`.
//!
//! The registry has no keyword for 61, 63, 68, 99, 114, 148 to 254 and 255 (reserved); they can
//! only be given as numbers.  A keyword of the IPv6 extension headers (HOPOPT, IPv6-Route,
//! IPv6-Frag, IPv6-Opts) is the number of the header, and the Information Element of an IPv6
//! packet is the Next Header of the last header, so such a value selects IPv4 packets only.

/// `(keyword, number)` of the registry, in the order of the numbers.  The registry marks ARGUS,
/// SWIPE, MICP and SM as deprecated; they are kept.
const IANA_PROTOCOLS: &[(&str, u8)] = &[
    ("HOPOPT", 0),
    ("ICMP", 1),
    ("IGMP", 2),
    ("GGP", 3),
    ("IPv4", 4),
    ("ST", 5),
    ("TCP", 6),
    ("CBT", 7),
    ("EGP", 8),
    ("IGP", 9),
    ("BBN-RCC-MON", 10),
    ("NVP-II", 11),
    ("PUP", 12),
    ("ARGUS", 13),
    ("EMCON", 14),
    ("XNET", 15),
    ("CHAOS", 16),
    ("UDP", 17),
    ("MUX", 18),
    ("DCN-MEAS", 19),
    ("HMP", 20),
    ("PRM", 21),
    ("XNS-IDP", 22),
    ("TRUNK-1", 23),
    ("TRUNK-2", 24),
    ("LEAF-1", 25),
    ("LEAF-2", 26),
    ("RDP", 27),
    ("IRTP", 28),
    ("ISO-TP4", 29),
    ("NETBLT", 30),
    ("MFE-NSP", 31),
    ("MERIT-INP", 32),
    ("DCCP", 33),
    ("3PC", 34),
    ("IDPR", 35),
    ("XTP", 36),
    ("DDP", 37),
    ("IDPR-CMTP", 38),
    ("TP++", 39),
    ("IL", 40),
    ("IPv6", 41),
    ("SDRP", 42),
    ("IPv6-Route", 43),
    ("IPv6-Frag", 44),
    ("IDRP", 45),
    ("RSVP", 46),
    ("GRE", 47),
    ("DSR", 48),
    ("BNA", 49),
    ("ESP", 50),
    ("AH", 51),
    ("I-NLSP", 52),
    ("SWIPE", 53),
    ("NARP", 54),
    ("Min-IPv4", 55),
    ("TLSP", 56),
    ("SKIP", 57),
    ("IPv6-ICMP", 58),
    ("IPv6-NoNxt", 59),
    ("IPv6-Opts", 60),
    ("CFTP", 62),
    ("SAT-EXPAK", 64),
    ("KRYPTOLAN", 65),
    ("RVD", 66),
    ("IPPC", 67),
    ("SAT-MON", 69),
    ("VISA", 70),
    ("IPCV", 71),
    ("CPNX", 72),
    ("CPHB", 73),
    ("WSN", 74),
    ("PVP", 75),
    ("BR-SAT-MON", 76),
    ("SUN-ND", 77),
    ("WB-MON", 78),
    ("WB-EXPAK", 79),
    ("ISO-IP", 80),
    ("VMTP", 81),
    ("SECURE-VMTP", 82),
    ("VINES", 83),
    ("IPTM", 84),
    ("NSFNET-IGP", 85),
    ("DGP", 86),
    ("TCF", 87),
    ("EIGRP", 88),
    ("OSPFIGP", 89),
    ("Sprite-RPC", 90),
    ("LARP", 91),
    ("MTP", 92),
    ("AX.25", 93),
    ("IPIP", 94),
    ("MICP", 95),
    ("SCC-SP", 96),
    ("ETHERIP", 97),
    ("ENCAP", 98),
    ("GMTP", 100),
    ("IFMP", 101),
    ("PNNI", 102),
    ("PIM", 103),
    ("ARIS", 104),
    ("SCPS", 105),
    ("QNX", 106),
    ("A/N", 107),
    ("IPComp", 108),
    ("SNP", 109),
    ("Compaq-Peer", 110),
    ("IPX-in-IP", 111),
    ("VRRP", 112),
    ("PGM", 113),
    ("L2TP", 115),
    ("DDX", 116),
    ("IATP", 117),
    ("STP", 118),
    ("SRP", 119),
    ("UTI", 120),
    ("SMP", 121),
    ("SM", 122),
    ("PTP", 123),
    ("ISIS over IPv4", 124),
    ("FIRE", 125),
    ("CRTP", 126),
    ("CRUDP", 127),
    ("SSCOPMCE", 128),
    ("IPLT", 129),
    ("SPS", 130),
    ("PIPE", 131),
    ("SCTP", 132),
    ("FC", 133),
    ("RSVP-E2E-IGNORE", 134),
    ("Mobility Header", 135),
    ("UDPLite", 136),
    ("MPLS-in-IP", 137),
    ("manet", 138),
    ("HIP", 139),
    ("Shim6", 140),
    ("WESP", 141),
    ("ROHC", 142),
    ("Ethernet", 143),
    ("AGGFRAG", 144),
    ("NSH", 145),
    ("Homa", 146),
    ("BIT-EMU", 147),
];

/// The number of a keyword of the registry.  The IANA keywords are in mixed case (`IPv6-ICMP`);
/// they are compared without regard to the case, and the text is not trimmed.
pub(super) fn protocol_number(keyword: &str) -> Option<u8> {
    IANA_PROTOCOLS
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(keyword))
        .map(|(_, number)| *number)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_is_in_the_order_of_the_numbers_and_has_no_keyword_twice() {
        // 0 to 147 are assigned; 61, 63, 68, 99 and 114 have no keyword.
        assert_eq!(IANA_PROTOCOLS.len(), 148 - 5);
        for number in [61, 63, 68, 99, 114] {
            assert!(IANA_PROTOCOLS.iter().all(|(_, n)| *n != number), "{number}");
        }
        for pair in IANA_PROTOCOLS.windows(2) {
            assert!(pair[0].1 < pair[1].1, "{pair:?}");
        }
        for (i, (a, _)) in IANA_PROTOCOLS.iter().enumerate() {
            for (b, _) in &IANA_PROTOCOLS[i + 1..] {
                assert!(!a.eq_ignore_ascii_case(b), "{a} and {b}");
            }
        }
    }

    #[test]
    fn the_keywords_of_the_common_protocols_are_those_of_the_registry() {
        for (keyword, number) in [
            ("ICMP", 1),
            ("IGMP", 2),
            ("IPv4", 4),
            ("TCP", 6),
            ("UDP", 17),
            ("DCCP", 33),
            ("IPv6", 41),
            ("GRE", 47),
            ("ESP", 50),
            ("AH", 51),
            ("IPv6-ICMP", 58),
            ("IPv6-NoNxt", 59),
            ("OSPFIGP", 89),
            ("PIM", 103),
            ("VRRP", 112),
            ("SCTP", 132),
            ("UDPLite", 136),
            ("BIT-EMU", 147),
        ] {
            assert_eq!(protocol_number(keyword), Some(number), "{keyword}");
        }
    }

    #[test]
    fn the_case_does_not_matter_and_the_text_is_not_trimmed() {
        assert_eq!(protocol_number("tcp"), Some(6));
        assert_eq!(protocol_number("ipv6-icmp"), Some(58));
        assert_eq!(protocol_number("ISIS OVER IPV4"), Some(124));
        assert_eq!(protocol_number(" TCP"), None);
        assert_eq!(protocol_number("TCP "), None);
        assert_eq!(protocol_number(""), None);
        // not a keyword of the registry
        assert_eq!(protocol_number("ICMPv6"), None);
    }
}
