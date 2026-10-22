// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: outside every crate; reported, never scanned.

#[cfg(unix)]
pub fn unix_only() {}
