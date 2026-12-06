// SPDX-License-Identifier: AGPL-3.0-only
//! A tooling crate: every tracked file below it is read, whether or not a module reaches it.

pub mod escape;
// Violation inside: a directory named `fixtures` is scanned, only exact paths are exempt.
pub mod fixtures;
// Violation inside: a directory named `target` is scanned, build output is untracked.
pub mod target;

// Violation.
#[cfg(not(clippy))]
pub fn tool() {}
