// SPDX-License-Identifier: AGPL-3.0-only
//! Fixture: an `allow` of either lint is refused.

#[allow(clippy::disallowed_methods)]
/// A banned method call.
pub fn method() -> u32 {
    std::process::id()
}

#[allow(clippy::disallowed_types)]
/// A banned type.
pub fn kind() -> std::collections::HashSet<u8> {
    std::collections::HashSet::new()
}
