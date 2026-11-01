// SPDX-License-Identifier: AGPL-3.0-only
//! A planted package in the exempt tree: nothing compiles it with clippy.

#[cfg(clippy)]
pub fn planted() {}
