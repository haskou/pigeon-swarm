// SPDX-License-Identifier: AGPL-3.0-only
//! Fixture: an `allow` of the clippy group `all`, which holds both lints, is refused.

#[allow(clippy::all)]
/// A banned method call.
pub fn method() -> u32 {
    std::process::id()
}

#[allow(clippy::all)]
/// A banned type.
pub fn kind() -> std::collections::HashSet<u8> {
    std::collections::HashSet::new()
}
