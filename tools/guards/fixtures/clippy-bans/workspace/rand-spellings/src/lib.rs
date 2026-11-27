// SPDX-License-Identifier: AGPL-3.0-only
//! One file per spelling of a banned randomness item; each file holds exactly one hit, which the
//! test names by the file. Every locked version is named in code by `versions`, so each unit loads it.
#![allow(
    deprecated,
    unused,
    reason = "throwaway fixture, never run; only the disallowed-* lints matter"
)]

pub mod spellings;
pub mod versions;
