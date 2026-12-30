// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! Builds the Cache Layout and [`LayoutEncoder`] for the preset (command-line, no `--config`)
//! export path, matching `build_templates()` in `src/exporter/export_template.rs`.

use crate::cache::layout::compile::{
    FieldSpec, Layout, REVERSE_ENTERPRISE_NUMBER, Settings, TableMode, compile,
};
use crate::cache::layout::export::{LayoutEncoder, Orientation, RecordMode, TemplateIds};
use crate::common::TrackLevel;
use crate::config::generated::{IpfixCache, IpfixCacheTimeoutCacheCacheLayout};

/// Command-line options that determine the preset Cache Layout and Template fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PresetOptions {
    pub track_level: TrackLevel,
    pub bi_flag: bool,
    pub time_format: u8,
    pub max_num_label: u8,
    /// 9 (NetFlow v9) or 10 (IPFIX).
    pub version: u16,
    pub if_index: u32,
}

impl Default for PresetOptions {
    fn default() -> Self {
        PresetOptions {
            track_level: TrackLevel::Full,
            bi_flag: false,
            time_format: 0,
            max_num_label: 0,
            version: 10,
            if_index: 0,
        }
    }
}

fn field(name: &str, ie_id: u16, length: u16, is_flow_key: bool) -> FieldSpec {
    FieldSpec {
        name: name.to_string(),
        ie_name: None,
        ie_id: Some(ie_id),
        length: Some(length),
        enterprise_number: None,
        is_flow_key,
    }
}

fn reverse_field(name: &str, ie_id: u16, length: u16) -> FieldSpec {
    FieldSpec {
        name: name.to_string(),
        ie_name: None,
        ie_id: Some(ie_id),
        length: Some(length),
        enterprise_number: Some(REVERSE_ENTERPRISE_NUMBER),
        is_flow_key: false,
    }
}

/// Returns the [`FieldSpec`] list of the preset Layout in the exact field order of
/// `build_templates()`.
pub fn preset_specs(options: &PresetOptions) -> Vec<FieldSpec> {
    let mut specs = vec![
        // IPv6 address keys are mapped to IPv4 (8, 12) for IPv4 variants when split.
        field("srcIp", 27, 16, true),
        field("dstIp", 28, 16, true),
    ];

    // Time fields: absolute timestamps are IPFIX only; NetFlow v9 always uses sysUpTime.
    if options.version == 10 && options.time_format == b's' {
        specs.push(field("flowStart", 150, 4, false));
        specs.push(field("flowEnd", 151, 4, false));
    } else if options.version == 10 && options.time_format == b'm' {
        specs.push(field("flowStart", 152, 8, false));
        specs.push(field("flowEnd", 153, 8, false));
    } else if options.version == 10 && options.time_format == b'M' {
        specs.push(field("flowStart", 154, 8, false));
        specs.push(field("flowEnd", 155, 8, false));
    } else if options.version == 10 && options.time_format == b'n' {
        specs.push(field("flowStart", 156, 8, false));
        specs.push(field("flowEnd", 157, 8, false));
    } else {
        specs.push(field("flowStart", 22, 4, false));
        specs.push(field("flowEnd", 21, 4, false));
    }

    // Common fields
    specs.push(field("octets", 1, 4, false));
    specs.push(field("packets", 2, 4, false));
    specs.push(field("ingressInterface", 10, 4, false));
    specs.push(field("egressInterface", 14, 4, false));
    specs.push(field("flowDirection", 61, 1, false));
    specs.push(field("flowEndReason", 136, 1, false));

    // Transport fields (ICMP variants drop 6 and 7, and replace 11 with 32 or 139).
    specs.push(field("srcPort", 7, 2, true));
    specs.push(field("dstPort", 11, 2, true));
    specs.push(field("protocol", 4, 1, true));
    specs.push(field("tcpFlags", 6, 1, false));
    specs.push(field("ipVersion", 60, 1, true));
    specs.push(field("tos", 5, 1, false));

    if options.track_level >= TrackLevel::FullVlan {
        specs.push(field("vlanId", 58, 2, true));
        // postVlanId (59) is always extracted as 0 and has no pair in pairs.rs.
        specs.push(field("postVlanId", 59, 2, false));
    }
    if options.track_level >= TrackLevel::FullVlanEther {
        specs.push(field("srcMac", 56, 6, true));
        specs.push(field("dstMac", 57, 6, true));
    }

    // Reverse fields for Biflow (RFC 5103); ICMP variants drop reverse fields.
    if options.bi_flag && options.version == 10 {
        specs.push(reverse_field("revOctets", 1, 4));
        specs.push(reverse_field("revPackets", 2, 4));
        specs.push(reverse_field("revTos", 5, 1));
        specs.push(reverse_field("revTcpFlags", 6, 1));
    }

    // MPLS label stack sections (70..=79), 3 octets each.
    for k in 0..options.max_num_label.min(10) {
        specs.push(field(
            &format!("mpls{}", k + 1),
            70 + u16::from(k),
            3,
            false,
        ));
    }

    specs
}

/// Compiles the preset [`Layout`] for `options`.
pub fn preset_layout(options: &PresetOptions) -> Result<Layout, Vec<String>> {
    // The settings of a cacheLayout and of a Cache that have none of these leaves.
    let cache_layout = IpfixCacheTimeoutCacheCacheLayout::default();
    let settings = Settings {
        mode: TableMode::from(&cache_layout.direction_or_default()),
        ipv4_map_ipv6: cache_layout.ipv4_map_ipv6_or_default(),
        icmp_type_code_as_destination_transport_port: cache_layout
            .icmp_type_code_as_destination_transport_port_or_default(),
        // Not a leaf of the model: the fixed flow table takes a missing key value as 0.
        zero_missing_keys: true,
        counter_watermark: IpfixCache::default().counter_watermark_or_default(),
    };
    let mut layout = compile(&preset_specs(options), settings)?;
    layout.softflowd_keys = true;
    Ok(layout)
}

/// Builds the preset [`Layout`] and [`LayoutEncoder`] for `options`.
pub fn preset_encoder(options: &PresetOptions) -> Result<(Layout, LayoutEncoder), String> {
    let layout = preset_layout(options).map_err(|errs| errs.join("; "))?;
    let mut encoder = LayoutEncoder::new(&layout, TemplateIds::SOFTFLOWD, options.version, true)?;
    encoder.record_mode = if options.bi_flag && options.version == 10 {
        RecordMode::Single
    } else {
        RecordMode::Split
    };
    encoder.orientation = Orientation::LowerSide;
    encoder.if_index = options.if_index;
    Ok((layout, encoder))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preset_compiles_for_all_time_formats_and_versions() {
        for version in [9u16, 10u16] {
            for time_format in [0u8, b's', b'm', b'M', b'n'] {
                for bi_flag in [false, true] {
                    let opts = PresetOptions {
                        version,
                        time_format,
                        bi_flag,
                        ..PresetOptions::default()
                    };
                    let (_layout, encoder) = preset_encoder(&opts).expect("preset should build");
                    assert_eq!(encoder.version, version);
                    assert_eq!(encoder.option_template_id, 256);
                }
            }
        }
    }

    #[test]
    fn the_settings_of_the_preset_are_the_yang_defaults() {
        let layout = preset_layout(&PresetOptions::default()).unwrap();
        assert_eq!(layout.mode, TableMode::Bi);
        assert!(layout.ipv4_map_ipv6);
        assert!(layout.icmp_type_code_as_destination_transport_port);
        assert_eq!(layout.counter_watermark, 99);
    }

    #[test]
    fn preset_compiles_for_track_levels_and_mpls() {
        for track_level in [
            TrackLevel::Full,
            TrackLevel::FullVlan,
            TrackLevel::FullVlanEther,
        ] {
            for max_num_label in [0u8, 3u8, 10u8] {
                let opts = PresetOptions {
                    track_level,
                    max_num_label,
                    bi_flag: true,
                    version: 10,
                    ..PresetOptions::default()
                };
                let (layout, encoder) = preset_encoder(&opts).expect("preset should build");
                assert!(layout.zero_missing_keys);
                assert!(layout.ipv4_map_ipv6);
                assert!(layout.icmp_type_code_as_destination_transport_port);
                assert_eq!(encoder.record_mode, RecordMode::Single);
                assert_eq!(encoder.orientation, Orientation::LowerSide);
            }
        }
    }
}
