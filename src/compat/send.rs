// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The export of the flows of the fixed flow table.

use crate::common::{Flow, FlowTrackParameters, cpu_clock};
use crate::exporter::{
    NetflowTarget, send_ipfix, send_ipfix_bi, send_netflow_v1, send_netflow_v5, send_netflow_v9,
};

pub struct SendParameter<'a> {
    pub flows: &'a [&'a Flow],
    pub target: &'a NetflowTarget,
    pub ifidx: u16,
    pub param: &'a mut FlowTrackParameters,
    pub verbose: bool,
}

pub fn send_flows(mut sp: SendParameter) -> i32 {
    let gauge_clock = sp.param.gauge_clock;
    let start = if gauge_clock { cpu_clock() } else { 0 };
    let r = match sp.target.version {
        1 => send_netflow_v1(&mut sp),
        5 => send_netflow_v5(&mut sp),
        // The daemon exports NetFlow v9 and IPFIX from a Cache Layout.
        #[cfg(feature = "softflowd_compat")]
        9 => send_netflow_v9(&mut sp),
        #[cfg(feature = "softflowd_compat")]
        10 => {
            if sp.param.bidirection {
                send_ipfix_bi(&mut sp)
            } else {
                send_ipfix(&mut sp)
            }
        }
        0x7fff0001 => {
            #[cfg(feature = "ntopng")]
            {
                crate::exporter::ntopng::send_ntopng(&mut sp)
            }
            #[cfg(not(feature = "ntopng"))]
            {
                -1
            }
        }
        _ => -1,
    };
    if gauge_clock {
        let elapsed = cpu_clock() - start;
        sp.param.export_clocks += elapsed as i64;
        sp.param.export_calls += 1;
    }
    r
}
