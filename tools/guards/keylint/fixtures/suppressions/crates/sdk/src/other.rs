// SPDX-License-Identifier: AGPL-3.0-only
//! A file that has no row: nothing may be suppressed here.

/// Denying a guarded lint is the rule and is never recorded.
#[deny(clippy::disallowed_methods)]
pub fn plain() -> u32 {
    7
}
