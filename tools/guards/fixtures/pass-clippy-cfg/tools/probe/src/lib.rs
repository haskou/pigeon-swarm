// SPDX-License-Identifier: AGPL-3.0-only
//! A tooling crate with legitimate mentions of clippy.
#![allow(clippy::pedantic)]

pub mod fixtures;
pub mod target;

#[cfg_attr(test, allow(clippy::unwrap_used, reason = "tests"))]
#[expect(clippy::too_many_lines, reason = "fixture")]
#[clippy::cognitive_complexity = "30"]
pub fn run() -> [&'static str; 2] {
    ["cargo", "clippy_driver"]
}
