// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: `pigeon-platform` may expect `disallowed_methods` in test_files.rs only.

pub mod test_files;

// Violation: a conditional allow is still an allow.
#[cfg_attr(feature = "lenient", allow(clippy::disallowed_methods))]
pub fn lenient() {}
