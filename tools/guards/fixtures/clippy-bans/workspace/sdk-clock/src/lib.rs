// SPDX-License-Identifier: AGPL-3.0-only
//! One planted use per shape of the clock rule, one file per shape in `shapes`. Nothing here is ever run.
#![allow(
    deprecated,
    unused,
    reason = "throwaway fixture, never run; only the disallowed-* lints matter"
)]

// Loads every locked version of the randomness crates, so the unit resolves each randomness entry.
use randomness_versions as _;

pub mod shapes;
