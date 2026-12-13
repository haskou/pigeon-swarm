// SPDX-License-Identifier: AGPL-3.0-only
//! Fixture: an `allow` behind `cfg_attr(windows, ..)` is no attribute on a Linux host, so the bans fire there, and the
//! compiler refuses it where `windows` holds.

#[cfg_attr(windows, allow(clippy::disallowed_methods))]
/// A banned method call.
pub fn method() -> u32 {
    std::process::id()
}

#[cfg_attr(windows, allow(clippy::disallowed_types))]
/// A banned type.
pub fn kind() -> std::collections::HashSet<u8> {
    std::collections::HashSet::new()
}
