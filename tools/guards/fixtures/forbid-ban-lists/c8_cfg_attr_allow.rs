// SPDX-License-Identifier: AGPL-3.0-only
//! Fixture: an `allow` behind a `cfg_attr` that is always on is refused.

#[cfg_attr(all(), allow(clippy::disallowed_methods))]
/// A banned method call.
pub fn method() -> u32 {
    std::process::id()
}

#[cfg_attr(all(), allow(clippy::disallowed_types))]
/// A banned type.
pub fn kind() -> std::collections::HashSet<u8> {
    std::collections::HashSet::new()
}
