// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! Code that is built only with `--features softflowd_compat`: implementations that follow the
//! structure of softflowd and that the daemon no longer uses.

pub mod capture;
pub mod expire;
pub mod export;
pub mod export_fixed;
pub mod export_ipfix;
mod export_template;
pub mod export_worker;
pub mod flow;
pub mod send;
pub mod stats;
