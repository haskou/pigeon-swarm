// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: the one crate allowed to hold platform cfg.

#[cfg(unix)]
pub fn unix_only() {}

#[cfg(windows)]
pub fn windows_only() {}

pub mod test_files;
