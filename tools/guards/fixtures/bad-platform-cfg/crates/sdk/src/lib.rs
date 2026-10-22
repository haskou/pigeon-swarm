// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: a library crate with platform cfg.

#[cfg(unix)]
pub fn unix_only() {}
