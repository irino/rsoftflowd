// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2002 Damien Miller <djm@mindrot.org>
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

use crate::common::FlowTrackParameters;
#[cfg(feature = "softflowd_compat")]
pub use crate::compat::expire::{
    expire_all_flows, expire_over_limit, flush_all_flows, force_expire, next_expire,
    next_expire_is_now, scan_expiries, update_flow_expiry,
};

/// Which flows `scan_expiries()` expires.
///
/// Original: softflowd.h, CE_EXPIRE_NORMAL, CE_EXPIRE_ALL and CE_EXPIRE_FORCED
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpireMode {
    /// Flows whose expiry time has passed, and the forced ones.
    Normal,
    /// Every flow.
    All,
    /// Only the forced ones (`expires_at == 0`), as with `-r`.
    Forced,
}

impl ExpireMode {
    /// The number the C version uses, as it appears in the debug log.
    pub fn c_value(self) -> i32 {
        match self {
            ExpireMode::Normal => 0,
            ExpireMode::All => -1,
            ExpireMode::Forced => 1,
        }
    }
}

/// Checks and updates boot time reinit if needed (-I).
pub fn check_boot_time_reinit(param: &mut FlowTrackParameters) {
    if param.boot_time_reinit != 0 {
        let now = crate::exporter::active_now(param);
        if now.tv_sec - param.system_boot_time.tv_sec > param.boot_time_reinit as i64 {
            param.system_boot_time = now;
        }
    }
}
