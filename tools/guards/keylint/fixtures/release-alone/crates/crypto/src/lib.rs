// SPDX-License-Identifier: AGPL-3.0-only
//! The adapter crate of the release-alone fixture.

mod keys;

/// Compiled in every build.
pub fn key_length() -> usize {
    keys::KEY_LENGTH
}

/// Exists only in the release profile of a build that does not turn on `cli-surface`: the key type is in no line of this function,
/// only in the type the compiler infers for the argument of `accepts`. The release build of the node crate alone compiles it.
#[cfg(all(not(debug_assertions), not(feature = "cli-surface")))]
pub fn release_without_the_cli(bytes: &[u8]) -> bool {
    keys::accepts(&bytes.try_into().unwrap()) //~ KEY-RELEASE
}
