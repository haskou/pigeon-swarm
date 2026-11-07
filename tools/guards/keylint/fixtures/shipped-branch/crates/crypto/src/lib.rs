// SPDX-License-Identifier: AGPL-3.0-only
//! The adapter crate of the shipped-branch fixture.

mod keys;

/// Compiled in every build.
pub fn key_length() -> usize {
    keys::KEY_LENGTH
}

/// The shipped product only: the key type exists in no line of this function, only in the type the compiler
/// infers for the argument of `accepts`.
#[cfg(not(feature = "test-support"))]
pub fn shipped_only(bytes: &[u8]) -> bool {
    keys::accepts(&bytes.try_into().unwrap()) //~ KEY
}
