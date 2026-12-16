// SPDX-License-Identifier: AGPL-3.0-only
//! Fixture: an `allow` under the old names of the two lints is refused.

#[allow(clippy::disallowed_method)]
/// A banned method call.
pub fn method() -> u32 {
    std::process::id()
}

#[allow(clippy::disallowed_type)]
/// A banned type.
pub fn kind() -> std::collections::HashSet<u8> {
    std::collections::HashSet::new()
}
