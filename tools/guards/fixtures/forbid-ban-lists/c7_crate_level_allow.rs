// SPDX-License-Identifier: AGPL-3.0-only
//! Fixture: a crate-level inner `allow` of both lints is refused.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

/// A banned method call.
pub fn method() -> u32 {
    std::process::id()
}

/// A banned type.
pub fn kind() -> std::collections::HashSet<u8> {
    std::collections::HashSet::new()
}
