// SPDX-License-Identifier: AGPL-3.0-only
//! An optional dependent of the adapter crate, behind the feature `keys`.

#[cfg(feature = "keys")]
pub fn optional_leak() -> usize { pigeon_crypto::leak_public().0.len() } //~ KEY
