// SPDX-License-Identifier: AGPL-3.0-only
//! Fixture: `allow(warnings)` does not lower either ban.

#![allow(warnings)]

/// A banned method call.
pub fn method() -> u32 {
    std::process::id()
}

/// A banned type.
pub fn kind() -> std::collections::HashSet<u8> {
    std::collections::HashSet::new()
}
