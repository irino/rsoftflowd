// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The records that a destination did not get are counted as dropped (RFC 7011 section 10.4).
//!
//! This is a test binary of its own because the templates depend on a process-wide counter.

// These tests use the exporter of src/compat/.
#![cfg(feature = "softflowd_compat")]

mod common;

use std::net::{Shutdown, TcpListener, TcpStream};

use rsoftflowd::common::FlowTrackParameters;
use rsoftflowd::exporter::{Destination, ExportSocket, NetflowTarget, SendParameter, send_flows};

#[test]
fn a_failed_send_counts_the_records_as_dropped() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let sender = TcpStream::connect(address).unwrap();
    // Every send fails from now on.
    sender.shutdown(Shutdown::Write).unwrap();
    let target = NetflowTarget {
        destinations: vec![Destination {
            socket: ExportSocket::Tcp(sender),
            arg: address.to_string(),
        }],
        version: 10,
        is_loadbalance: false,
    };
    let mut flow = common::make_dummy_flow();
    flow.octets = [100, 0];
    flow.packets = [1, 0];
    let mut param = FlowTrackParameters::default();
    send_flows(SendParameter {
        flows: &[&flow],
        target: &target,
        ifidx: 0,
        param: &mut param,
        verbose: false,
    });
    assert_eq!(param.flows_dropped, 1);
}
