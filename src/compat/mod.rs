// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! Code that is built only with `--features softflowd_compat`: implementations that follow the
//! structure of softflowd and that the daemon no longer uses.

pub mod export_ipfix;
mod export_template;
