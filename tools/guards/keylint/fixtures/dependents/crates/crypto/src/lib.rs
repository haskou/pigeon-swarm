// SPDX-License-Identifier: AGPL-3.0-only
//! The adapter crate of the dependents fixture: its library is clean.

mod keys;

pub use keys::leak_public;

/// A doctest that names a key type through the public API.
///
/// ```
/// let _hidden = pigeon_crypto::leak_public(); //~ KEY
/// ```
pub fn documented() {}
