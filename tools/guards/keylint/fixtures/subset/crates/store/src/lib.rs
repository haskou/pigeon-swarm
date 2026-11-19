// SPDX-License-Identifier: AGPL-3.0-only
//! A member whose call returns a key type only while the feature `test-support` of the crypto crate is on: in the whole
//! workspace pigeon-node turns it on, in `cargo check -p pigeon-store` without workspace feature unification it is off.

pub fn from_alias() -> usize { pigeon_crypto::exposed().0.len() } //~ KEY
