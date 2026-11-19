// SPDX-License-Identifier: AGPL-3.0-only
//! The module-level gate shape of the state and verdict modules: the inner `deny` below is the line
//! those modules carry, and the `_` arm after it is reported once by `clippy::wildcard_enum_match_arm`.
#![deny(clippy::wildcard_enum_match_arm)]

/// A verdict with three variants.
#[derive(Clone, Copy)]
pub enum Verdict {
    /// First.
    Accept,
    /// Second.
    Refuse,
    /// Third.
    Defer,
}

/// Names a verdict with a catch-all arm.
#[must_use]
pub fn name(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Accept => "accept",
        _ => "other",
    }
}
