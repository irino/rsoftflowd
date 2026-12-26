// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! `rsoftflowd_collector`, the stand-alone flow collector; see `rsoftflowd::collector_cli`.
//!
//! Original: `collector_main.c`.
#![forbid(unsafe_code)]

fn main() {
    rsoftflowd::collector_cli::run(std::env::args_os());
}
