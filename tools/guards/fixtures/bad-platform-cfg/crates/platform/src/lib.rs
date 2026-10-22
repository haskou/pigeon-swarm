// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: allowed platform cfg.

#[cfg(unix)]
pub fn unix_only() {}
