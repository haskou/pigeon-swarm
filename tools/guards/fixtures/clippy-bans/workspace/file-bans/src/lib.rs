// SPDX-License-Identifier: AGPL-3.0-only
//! One planted use of every file ban, each exactly once in `forms` (case 1), and
//! one file per spelling in `spellings` (case 2). Nothing here is ever run.
#![allow(
    deprecated,
    unused,
    reason = "throwaway fixture, never run; only the disallowed-* lints matter"
)]

// Loads every locked version of the randomness crates, so the unit resolves each randomness entry.
use randomness_versions as _;

pub mod forms;
pub mod spellings;
