// SPDX-License-Identifier: AGPL-3.0-only
//! A tooling crate: scanned like a member, every file it reaches and every file below it.

pub mod escape;
pub mod gates;
// Violation inside: a directory named `fixtures` is scanned, only exact paths are exempt.
pub mod fixtures;
// Violation inside: `src/target` is not the crate-root `target` directory, which is the only one
// pruned.
pub mod target;

// Violation inside: an `include!` of a file that is not Rust by extension.
include!("snippet.inc");

// Violation.
#[cfg(not(clippy))]
pub fn tool() {}
