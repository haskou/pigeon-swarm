// SPDX-License-Identifier: AGPL-3.0-only
//! The workspace dependency of the audit fixture.

/// Nothing a banned row names.
#[must_use]
pub fn answer() -> usize {
    1
}

/// A macro of a dependency that expands into the caller: clippy judges the expansion at the call site, in the
/// crate that calls it.
#[macro_export]
macro_rules! wall_clock {
    () => {
        std::time::SystemTime::now()
    };
}
